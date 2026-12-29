#!/usr/bin/env python3
"""Robot Field Diagnostic Tool v3.1 — on-demand, read-only Linux inspection.
Python 3.8+; standard library only. No packet capture or probes.
The explicit 'identify' action is the only one that joins the ROS 2 graph (one short-lived node, no pub/sub).
The explicit 'lidar-info' action is the only one that talks to a sensor: a read-only CoLa2 identity query to SICK devices.
Root is used only when the operator enabled sudo, and only for two fixed read-only jobs: `ss -p` and the
packet-header counter in TRAFFIC_PROBE (IPv4 headers and the SICK scan-data header only, no payload stored, nothing transmitted).
"""
import struct
import argparse
import datetime
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

VERSION = '4.0.0'
ROOT = Path('/sys/class/net')
MAX_OUTPUT = 1_000_000
MAX_ROWS = 1000
MIN_REQUEST_INTERVAL = 2.0


def read(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return None


def integer(v):
    try:
        return int(v)
    except (ValueError, TypeError):
        return None


def number(v):
    try:
        n=float(v)
        return n if 0<n<float('inf') else None
    except (ValueError,TypeError):
        return None


def run(args, errors, timeout=3):
    if not shutil.which(args[0]):
        errors.append(f'{args[0]}: not installed')
        return None
    try:
        r = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           text=True, errors='replace', timeout=timeout,
                           env=dict(os.environ, LC_ALL='C', SYSTEMD_PAGER='cat'))
        if r.returncode != 0:
            errors.append(f'{" ".join(args[:3])}: {r.stderr.strip()[:300] or r.returncode}')
            return None
        if r.stderr.strip():
            errors.append(f'{args[0]}: {r.stderr.strip()[:300]}')
        if len(r.stdout) > MAX_OUTPUT:
            errors.append(f'{args[0]}: output exceeds limit; result omitted')
            return None
        return r.stdout
    except (OSError, subprocess.TimeoutExpired) as e:
        errors.append(f'{args[0]}: {e}')
        return None


def ip_json(args, errors):
    out = run(['ip', '-j'] + args, errors)
    if out is None:
        return None
    try:
        d = json.loads(out)
        if not isinstance(d, list):
            raise ValueError('not a list')
        if len(d) > MAX_ROWS:
            errors.append('ip: result truncated')
        return d[:MAX_ROWS]
    except ValueError as e:
        errors.append(f'ip JSON: {e}')
        return None


def netdev():
    data = read('/proc/net/dev')
    if data is None:
        return None
    keys = ('rx_bytes','rx_packets','rx_errors','rx_dropped','rx_fifo','rx_frame','rx_compressed','rx_multicast',
            'tx_bytes','tx_packets','tx_errors','tx_dropped','tx_fifo','tx_collisions','tx_carrier','tx_compressed')
    out = {}
    for line in data.splitlines()[2:]:
        if ':' not in line:
            continue
        iface, vals = line.rsplit(':', 1)
        vals = vals.split()
        if len(vals) >= len(keys):
            out[iface.strip()] = dict(zip(keys, map(integer, vals)))
    return out


def interfaces(errors, selected, light=False):
    # No RTM_GETLINK dump: use generic /proc counters and existing sysfs metadata.
    # Generic driver statistics getters may still have driver-dependent overhead.
    counters=netdev()
    if counters is None: errors.append('/proc/net/dev unavailable')
    addresses={}
    if not light:
        # One local ioctl socket; never bind/connect/send/receive network data.
        # Primary IPv4 only; IPv6 addresses from procfs. Secondary IPv4 not enumerated.
        import fcntl, struct
        try:
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as local:
                for p in ROOT.iterdir():
                    arg=struct.pack('256s',p.name.encode()[:15])
                    try:
                        a=socket.inet_ntoa(fcntl.ioctl(local.fileno(),0x8915,arg)[20:24])
                        m=socket.inet_ntoa(fcntl.ioctl(local.fileno(),0x891b,arg)[20:24])
                        addresses.setdefault(p.name,[]).append(a+'/'+str(ipaddress.IPv4Network('0.0.0.0/'+m).prefixlen))
                    except (OSError,ValueError): pass
        except OSError as e: errors.append('IPv4 interface metadata: '+str(e))
        for row in (read('/proc/net/if_inet6') or '').splitlines():
            q=row.split()
            if len(q)==6:
                try: addresses.setdefault(q[5],[]).append(str(ipaddress.IPv6Address(int(q[0],16)))+'/'+str(int(q[2],16)))
                except ValueError: pass
    result=[]
    try: names=sorted(ROOT.iterdir())
    except OSError as e: errors.append(str(e)); return result
    for p in names:
        name=p.name
        if selected and name not in selected: continue
        ty=read(p/'type')
        kind='physical Ethernet' if (p/'device').exists() and ty=='1' and not (p/'wireless').exists() and not (p/'phy80211').exists() else ('CAN interface' if ty=='280' else 'other')
        flat=dict((counters or {}).get(name,{}))
        if kind=='physical Ethernet':
            for k in ('rx_crc_errors','rx_missed_errors','rx_fifo_errors','rx_frame_errors'):
                flat[k]=integer(read(p/'statistics'/k))
        speed=integer(read(p/'speed')) if kind=='physical Ethernet' else None
        flags=read(p/'flags')
        try: admin=bool(int(flags,16)&1)
        except (ValueError,TypeError): admin=None
        result.append(dict(name=name,ifindex=integer(read(p/'ifindex')),kind=kind,addresses=None if light else addresses.get(name,[]),mac=read(p/'address'),state=read(p/'operstate'),carrier=integer(read(p/'carrier')),speed_mbps=speed if speed is not None and speed>0 else None,duplex=read(p/'duplex') if kind=='physical Ethernet' else None,carrier_changes=integer(read(p/'carrier_changes')),carrier_down_count=integer(read(p/'carrier_down_count')),carrier_up_count=integer(read(p/'carrier_up_count')),admin_up=admin,counters=flat))
    return result

def uvc_modes(path, errors):
    """Stream formats a UVC camera advertises, from the descriptor copy the kernel cached at plug-in.
    Reading this sysfs file does not talk to the device and does not open /dev/video*."""
    try:
        with open(path,'rb') as h: d=h.read(65536)
    except OSError as e:
        errors.append('USB descriptors: '+str(e)[:120]); return None
    out=[]; cur=None; streaming=False; i=0; frames=0
    def fps(v): return round(1e7/v,2) if v else None
    while i+2<=len(d):
        n,t=d[i],d[i+1]
        if n<2 or i+n>len(d): break
        b=d[i:i+n]; i+=n
        if t==4 and n>=9:
            streaming=b[5]==0x0e and b[6]==2; continue
        if t!=0x24 or not streaming or n<3: continue
        sub=b[2]
        if sub in (0x04,0x10) and n>=21:
            cc=bytes(b[5:9]); name=cc.decode('ascii','replace').strip() if all(32<=c<127 for c in cc) else cc.hex()
            cur=dict(format=name,bits_per_pixel=b[21] if n>21 else None,modes=[]); out.append(cur)
        elif sub==0x06:
            cur=dict(format='MJPG',bits_per_pixel=None,modes=[]); out.append(cur)
        elif sub in (0x05,0x07,0x11) and cur is not None and n>=26:
            w,h=struct.unpack_from('<HH',b,5)
            pos=21 if sub==0x11 else 25
            first=pos+5 if sub==0x11 else pos+1   # frame-based frames carry dwBytesPerLine before the interval list
            kind=b[pos]; vals=[struct.unpack_from('<I',b,first+4*k)[0] for k in range((n-first)//4)]
            if kind==0 and len(vals)>=2: rates=[fps(vals[1]),fps(vals[0])]   # continuous: slowest..fastest
            else: rates=sorted({fps(v) for v in vals[:kind]}-{None},reverse=True)
            frames+=1
            if frames<=120: cur['modes'].append(dict(width=w,height=h,fps=rates))
    return dict(formats=out,mode_count=frames) if out else None


def usb_inventory(errors, root=Path('/sys/bus/usb/devices'), classes=Path('/sys/class'), light=False):
    # Cached sysfs metadata only. Never open /dev/bus/usb, tty or video devices.
    try:
        entries=sorted(root.iterdir(), key=lambda x:x.name)
    except OSError as e:
        errors.append('USB inventory: '+str(e)); return None
    if len(entries)>512:
        errors.append('USB inventory exceeds limit; omitted'); return None
    rows=[]
    for p in entries:
        if not re.fullmatch(r'(?:usb\d+|\d+-\d+(?:\.\d+)*)',p.name): continue
        vid,pid=read(p/'idVendor'),read(p/'idProduct')
        if vid is None or pid is None: continue
        devnum=integer(read(p/'devnum'))
        ifaces=[]
        for q in ([] if light else entries):
            if not q.name.startswith(p.name+':'): continue
            driver=q/'driver'
            ifaces.append(dict(name=q.name,driver=driver.resolve().name if driver.is_symlink() else None,
                               interface_class=read(q/'bInterfaceClass')))
        row=dict(path=p.name,vid=vid,pid=pid,manufacturer=None if light else read(p/'manufacturer'),product=None if light else read(p/'product'),serial=read(p/'serial'),
                 speed_mbps=number(read(p/'speed')),busnum=integer(read(p/'busnum')),devnum=devnum,
                 device_class=read(p/'bDeviceClass'),interfaces=ifaces,nodes=[])
        if not light:
            row.update(revision=read(p/'bcdDevice'),usb_version=(read(p/'version') or '').strip() or None,max_power=read(p/'bMaxPower'))
            if any(i['interface_class']=='0e' for i in ifaces): row['video']=uvc_modes(p/'descriptors',errors)
        if not p.exists() or integer(read(p/'devnum'))!=devnum:
            errors.append('USB changed during snapshot: '+p.name); continue
        rows.append(row)
    if light: return rows
    # Resolve existing class symlinks only; do not open device files.
    for cls in ('tty','video4linux','hidraw','net'):
        try:
            candidates=list((classes/cls).iterdir())
        except FileNotFoundError: continue
        except OSError as e:
            errors.append('USB class '+cls+': '+str(e)); continue
        if len(candidates)>512:
            errors.append('USB class '+cls+': inventory capped; omitted'); continue
        for c in candidates:
            if not (c/'device').exists(): continue
            parts=(c/'device').resolve().parts
            best=max((r for r in rows if r['path'] in parts),key=lambda r:parts.index(r['path']),default=None)
            if best is not None: best['nodes'].append((c.name if cls=='net' else '/dev/'+c.name))
    return rows


def can_inventory(ifaces, errors, details=False):
    # Default uses existing netdev counters only. Detailed rtnetlink CAN info
    # can call hardware-specific driver getters, so never query unless opted in.
    rows=[]
    source=None
    if details and any(i['kind']=='CAN interface' for i in ifaces):
        source=ip_json(['-details','-statistics','link','show','type','can'],errors)
    for i in ifaces:
        if i['kind']!='CAN interface': continue
        x=next((a for a in (source or []) if a.get('ifname')==i['name']),{})
        li=x.get('linkinfo') or {}; d=li.get('info_data') or {}
        xs=li.get('info_xstats') or x.get('xstats') or x.get('stats') if x else None
        # Some iproute2 versions use a nested CAN xstats dict; accept known keys only.
        if not isinstance(xs,dict): xs={}
        if isinstance(xs.get('can'),dict): xs=xs['can']
        aliases={'restarts':('restarts','restart','re-started'), 'bus_errors':('bus_error','bus_errors','bus-errors'),
                 'arbitration_lost':('arbitration_lost','arbit_lost','arbit-lost'), 'error_warning':('error_warning','error_warn','error-warn'),
                 'error_passive':('error_passive','error_pass','error-pass'), 'bus_off':('bus_off','bus-off')}
        events={k:next((xs[a] for a in aa if isinstance(xs.get(a),int)),None) for k,aa in aliases.items()}
        bt=d.get('bittiming') or {}; dbt=d.get('data_bittiming') or {}; berr=d.get('berr_counter') or d.get('berr-counter') or {}
        rows.append(dict(name=i['name'],ifindex=i['ifindex'],kind=li.get('info_kind') or 'CAN (type unverified)',
                         admin_up=i['admin_up'],operstate=i['state'],bus_state=d.get('state'),bitrate=bt.get('bitrate',d.get('bitrate')),
                         data_bitrate=dbt.get('bitrate',d.get('data_bitrate')),tx_error_counter=berr.get('tx'),rx_error_counter=berr.get('rx'),
                         restart_ms=d.get('restart_ms'),events=events,counters=i['counters'],details_requested=details))
    return rows


def proto_stats(path):
    raw = read(path)
    if raw is None:
        return None
    lines = raw.splitlines()
    result = {}
    for i in range(0,len(lines)-1,2):
        h, v = lines[i].split(), lines[i+1].split()
        if h and v and h[0]==v[0] and len(h)==len(v):
            result[h[0].rstrip(':')] = dict(zip(h[1:],map(integer,v[1:])))
    return result


def softnet():
    raw = read('/proc/net/softnet_stat')
    if raw is None:
        return None
    out = {'processed':0,'dropped':0,'time_squeeze':0,'cpu_rows':0}
    for line in raw.splitlines():
        try:
            a,b,c = [int(x,16) for x in line.split()[:3]]
        except ValueError:
            continue
        for k,v in zip(('processed','dropped','time_squeeze'),(a,b,c)):
            out[k]+=v
        out['cpu_rows']+=1
    return out


def endpoint(s):
    host, sep, port = s.rpartition(':')
    return {'ip':host.strip('[]') if sep else s, 'port':integer(port) if sep else None}


def parse_ss(text, protocol, errors):
    if text is None:
        return None
    rows=[]
    for line in text.splitlines():
        parts=line.split(None,5)
        if len(parts)<5 or not parts[1].isdigit() or not parts[2].isdigit():
            continue
        state,rq,sq,local,peer=parts[:5]
        detail=parts[5] if len(parts)>5 else ''
        def field(k):
            m=re.search(r'(?:^|\s)'+re.escape(k)+r':([^\s]+)',detail)
            return m.group(1) if m else None
        mem=re.search(r'skmem:\(([^)]*)\)',detail)
        memfields={}
        if mem:
            for item in mem.group(1).split(','):
                m=re.fullmatch(r'([a-z]+)(\d+)',item)
                if m: memfields[m.group(1)]=int(m.group(2))
        rows.append(dict(protocol=protocol,state=state,recv_q=int(rq),send_q=int(sq),local=endpoint(local),peer=endpoint(peer),
                         inode=field('ino'),cookie=field('sk'),processes=[{'name':n,'pid':int(p)} for n,p in re.findall(r'"([^"\n]+)",pid=(\d+)',detail)][:12],
                         bytes_received=integer(field('bytes_received')),bytes_acked=integer(field('bytes_acked')),
                         segs_in=integer(field('segs_in')),rtt=field('rtt'),retrans=field('retrans'),
                         socket_drops=memfields.get('d'),receive_buffer=memfields.get('rb'),receive_alloc=memfields.get('r')))
        if len(rows)>=MAX_ROWS:
            errors.append(f'{protocol}: socket list capped at {MAX_ROWS}; may be incomplete')
            break
    if text.strip() and not rows:
        errors.append(f'{protocol}: no socket rows parsed; check ss version')
        return None
    return rows


def stamp():
    return datetime.datetime.now().astimezone().isoformat(timespec='milliseconds')


def snapshot(selected=None, process_info=False, diagnostic_endpoint=None, can_details=False, light=False):
    start=time.monotonic()
    cpu=time.process_time()
    errors=[]
    ifaces=interfaces(errors,selected,light=light)
    iface_time=time.monotonic()
    usb=usb_inventory(errors,light=light)
    can=can_inventory(ifaces,errors,can_details and not light)
    routes=None if light else ip_json(['route','show'],errors)
    neighbors=None if light else ip_json(['neigh','show'],errors)
    tcp=parse_ss(run(['ss','-H','-O','-t','-a','-n','-i','-m','-e'],errors), 'TCP',errors)
    tcp_time=time.monotonic()
    if tcp is not None and diagnostic_endpoint:
        addr,port,peer,peerport=diagnostic_endpoint
        norm=lambda x: str(x).replace('::ffff:', '')
        tcp=[s for s in tcp if not (norm(s['local']['ip'])==norm(addr) and s['local']['port']==port and norm(s['peer']['ip'])==norm(peer) and s['peer']['port']==peerport)]
    udp=parse_ss(run(['ss','-H','-O','-u','-a','-n','-m','-e'],errors), 'UDP',errors)
    if process_info and not light:
        # Separate pass after the counter samples: -p walks /proc and must not skew interval timing.
        ident=lambda s: (s['cookie'],s['inode'],json.dumps([s['local'],s['peer']]))
        for rows,flag,name in ((tcp,'-t','TCP'),(udp,'-u','UDP')):
            if rows is None: continue
            text=sudo_run(['ss','-H','-O',flag,'-a','-n','-e','-p'],errors)
            owned=parse_ss(text if text is not None else run(['ss','-H','-O',flag,'-a','-n','-e','-p'],errors), name,errors)
            found={ident(s):s['processes'] for s in owned or [] if s['processes']}
            for s in rows: s['processes']=found.get(ident(s),[])
    snmp=proto_stats('/proc/net/snmp')
    uptime=read('/proc/uptime')
    return dict(version=VERSION, light=light, timestamp=stamp(), monotonic_s=time.monotonic(), iface_sample_s=iface_time, tcp_sample_s=tcp_time, process_info=process_info and not light, sudo=sudo_state(),
                hostname=socket.gethostname(), boot_id=read('/proc/sys/kernel/random/boot_id'),
                network_namespace=os.readlink('/proc/self/ns/net'), uid=os.geteuid(),
                uptime_s=float(uptime.split()[0]) if uptime else None, interfaces=ifaces,
                neighbors=neighbors, routes=routes,tcp=tcp,udp=udp,usb=usb,can=can,can_details=can_details and not light,
                udp_counters=snmp.get('Udp') if snmp is not None else None,
                tcp_counters=snmp.get('Tcp') if snmp is not None else None,softnet=softnet(),
                errors=errors,collection_wall_ms=round((time.monotonic()-start)*1000,1),
                python_cpu_ms=round((time.process_time()-cpu)*1000,1),
                limitations=['Current network namespace only; primary IPv4 and IPv6 metadata only; secondary IPv4 may be omitted. Socket owner processes are listed only for snapshot and the final measurement sample, and without sudo only those of the SSH user.',
                             'The current diagnostic SSH socket is excluded from the TCP list; interface counters still include SSH traffic.',
                             'Neighbor cache is not a live device inventory.',
                             'UDP sockets do not establish sensor data reception; queue/drop are not throughput.',
                             'TCP received bytes are socket-level evidence, not valid sensor payload or ROS publication. If kernel/iproute2 omits this field, result is unknown.',
                             'Counter resets, socket recreation, and historical timing are not inferred.',
                             'USB enumeration is not streaming proof. USB device files are never opened.',
                             'CAN RX counters are interface-wide; cannot identify individual CAN nodes or prove payload validity. Detailed CAN state/bitrate disabled by default because driver getters may access hardware.',
                             'Read-only kernel queries still consume resources; driver-specific statistic getters may access hardware. No zero-impact guarantee.'])


SUDO=dict(requested=False,password=None,ok=None,nopasswd=False,error=None)
TRAFFIC_PROBE=r"""
import json,select,socket,struct,sys,time
dur=float(sys.argv[1]); names=sys.argv[2:]
socks={}
for name in names:
    s=socket.socket(socket.AF_PACKET,socket.SOCK_DGRAM,socket.htons(0x0800))
    s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,8<<20)
    s.bind((name,0x0800)); s.setblocking(False); socks[s]=name
buf=bytearray(256); stats={}; lidar={}
def sick(b,p,n):
    # SICK safety scanner measurement datagram ("MS3 MD"), first fragment: data header + derived values block.
    d=p+24
    if n<d+52: return None
    off,size=struct.unpack_from('<HH',b,d+36)
    o=dict(format='SICK MS3',protocol_version='%d.%d'%(b[p+6],b[p+7]),device_version='%s%d.%d.%d'%(chr(b[d]) if 32<b[d]<127 else '?',b[d+1],b[d+2],b[d+3]),
           device_serial=struct.unpack_from('<I',b,d+4)[0],plug_serial=struct.unpack_from('<I',b,d+8)[0],channel=b[d+12],
           message_bytes=struct.unpack_from('<I',b,p+8)[0],
           blocks=[k for k,x in (('general_system_state',32),('derived_values',36),('measurement_data',40),('intrusion_data',44),('application_data',48)) if struct.unpack_from('<H',b,d+x+2)[0]])
    if size>=20 and n>=d+off+20:
        mult,beams,scan=struct.unpack_from('<HHH',b,d+off); start,res=struct.unpack_from('<ii',b,d+off+8)
        o.update(distance_unit_mm=mult,beams=beams,scan_time_ms=scan,start_angle_deg=round(start/4194304.0,4),
                 resolution_deg=round(res/4194304.0,5),interbeam_us=struct.unpack_from('<I',b,d+off+16)[0])
        o['plausible']=0<beams<=20000 and 0<o['resolution_deg']<5 and 5<=scan<=1000 and -360<=o['start_angle_deg']<=360
    return o
start=time.monotonic(); end=start+dur
while True:
    left=end-time.monotonic()
    if left<=0: break
    for s in select.select(list(socks),[],[],left)[0]:
        name=socks[s]
        for _ in range(512):
            try: n,addr=s.recvfrom_into(buf,256)
            except BlockingIOError: break
            if addr[2]==4 or n<20 or buf[0]>>4!=4: continue   # outgoing, or not IPv4
            ihl=(buf[0]&15)*4; proto=buf[9]; first=((buf[6]&0x1f)<<8|buf[7])==0
            port=(buf[ihl+2]<<8|buf[ihl+3]) if proto in (6,17) and first and n>=ihl+4 else 0
            k=(name,bytes(buf[12:16]),proto,port)
            v=stats.get(k)
            if v is None: v=stats[k]=[0,0]
            v[0]+=1; v[1]+=buf[2]<<8|buf[3]
            if proto==17 and first and n>=ihl+32 and buf[ihl+8:ihl+14]==b'MS3 MD':
                L=lidar.get((name,k[1]))
                if L is None: L=lidar[(name,k[1])]=dict(scans=0,datagrams=0,info=None)
                L['datagrams']+=1
                if buf[ihl+24:ihl+28]==b'\0\0\0\0':
                    L['scans']+=1
                    if L['info'] is None: L['info']=sick(buf,ihl+8,min(n,256))
elapsed=time.monotonic()-start
drops=0
for s in socks:
    try: drops+=struct.unpack('II',s.getsockopt(263,6,8))[1]
    except OSError: pass
out={}
for (name,src,proto,port),(pk,by) in stats.items():
    o=out.setdefault((name,src),dict(iface=name,ip=socket.inet_ntoa(src),packets=0,bytes=0,udp_bytes=0,tcp_bytes=0,ports={}))
    o['packets']+=pk; o['bytes']+=by
    if proto==17: o['udp_bytes']+=by
    if proto==6: o['tcp_bytes']+=by
    if port: o['ports'][('udp' if proto==17 else 'tcp')+':'+str(port)]=o['ports'].get(('udp' if proto==17 else 'tcp')+':'+str(port),0)+by
rows=sorted(out.values(),key=lambda o:-o['bytes'])[:100]
for o in rows: o['ports']=[k for k,_ in sorted(o['ports'].items(),key=lambda x:-x[1])[:6]]
for o in rows:
    L=lidar.get((o['iface'],socket.inet_aton(o['ip'])))
    if L: o['lidar']=dict(L['info'] or dict(format='SICK MS3'),scans_per_s=round(L['scans']/elapsed,2),datagrams_per_scan=round(L['datagrams']/L['scans'],1) if L['scans'] else None)
print('RFI_JSON'+json.dumps(dict(duration_s=round(elapsed,3),ifaces=names,kernel_drops=drops,sources=rows)))
"""


def sudo_state():
    return dict(requested=SUDO['requested'],ok=SUDO['ok'],nopasswd=SUDO['nopasswd'],error=SUDO['error'],calls_ms=SUDO.get('calls_ms',[]))


SUDO_DENIED=re.compile(r'incorrect password|try again|no password was provided|password is required|not in the sudoers|not allowed to|may not run sudo|a terminal is required',re.I)


def sudo_run(args, errors, timeout=8):
    """Run one fixed read-only command as root, in a single sudo invocation (no separate authentication step: sudo can be slow
    to start on robots whose hostname does not resolve). A rejected password or a hang is never retried in this session,
    so account lockout policies are not triggered."""
    if not SUDO['requested'] or SUDO['ok'] is False:
        return None
    if not shutil.which('sudo'):
        SUDO.update(ok=False,error='sudo not installed'); return None
    pw=SUDO['password']
    cmd=['sudo','-S','-p','']+args if pw else ['sudo','-n']+args
    t=time.monotonic()
    try:
        p=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,errors='replace',env=dict(os.environ,LC_ALL='C'))
    except OSError as e:
        SUDO.update(ok=False,error='sudo: '+str(e)[:120]); return None
    try:
        out,err=p.communicate((pw+'\n') if pw else '',timeout=timeout)
    except subprocess.TimeoutExpired:
        # sudo runs as root, so this user usually cannot kill it; do not wait for it either.
        try: p.kill()
        except OSError: pass
        for f in (p.stdin,p.stdout,p.stderr):
            try: f.close()
            except (OSError,ValueError): pass
        SUDO.update(ok=False,error='sudo %s did not finish within %d s (sudo itself may be slow to start: check that the hostname resolves, e.g. in /etc/hosts)'%(args[0],timeout))
        SUDO.setdefault('calls_ms',[]).append(round((time.monotonic()-t)*1000))
        return None
    SUDO.setdefault('calls_ms',[]).append(round((time.monotonic()-t)*1000))
    if p.returncode!=0 and SUDO_DENIED.search(err or ''):
        SUDO.update(ok=False,error=('sudo needs a password but none was given (key login)' if not pw else 'sudo authentication failed')+': '+err.strip()[-160:]); return None
    SUDO.update(ok=True,nopasswd=not pw)
    if p.returncode!=0:
        errors.append(f'sudo {args[0]}: {(err or "").strip()[-200:] or p.returncode}'); return None
    return out


def traffic(diagnostic_endpoint=None, seconds=3):
    """Per-source receive volume on the physical Ethernet ports, from IPv4 headers only. Needs root."""
    start=time.monotonic(); errors=[]
    names=sorted(p.name for p in ROOT.iterdir() if (p/'device').exists() and (read(p/'type') or '').strip()=='1'
                 and (read(p/'carrier') or '').strip()=='1' and not (p/'wireless').exists())[:8]
    out=dict(version=VERSION,timestamp=stamp(),hostname=socket.gethostname(),available=False,ifaces=names,sources=[])
    if not SUDO['requested']: out['error']='sudo not enabled'
    elif not names: out['error']='no Ethernet port with link'
    elif not all(re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}',n) for n in names): out['error']='unexpected interface name'
    else:
        raw=sudo_run(['python3','-I','-B','-c',TRAFFIC_PROBE,str(seconds)]+names,errors,timeout=seconds+12)
        m=re.search(r'^RFI_JSON(.*)$',raw or '',re.M)
        if m:
            out.update(json.loads(m.group(1)),available=True)
            peer=diagnostic_endpoint[2].replace('::ffff:','') if diagnostic_endpoint else None
            for o in out['sources']:
                o['mbps']=round(o['bytes']*8/out['duration_s']/1e6,4); o['pps']=round(o['packets']/out['duration_s'],1)
                o['diagnostic_pc']=o['ip']==peer
        else: out['error']=SUDO['error'] or (errors[-1] if errors else 'no result')
    out.update(sudo=sudo_state(),errors=errors,collection_wall_ms=round((time.monotonic()-start)*1000,1),
               note='Counts IPv4 packets arriving on physical Ethernet ports for a few seconds, grouped by source address. Only the first 256 bytes '
                    'of each packet are looked at, to read IP/UDP headers and the header of SICK safety-scanner data; nothing is stored or sent to the device. Fragmented datagrams count fully but show a port only on the first fragment.')
    return out


ROS_ENV=('ROS_DISTRO','ROS_DOMAIN_ID','RMW_IMPLEMENTATION','ROS_LOCALHOST_ONLY','ROS_DISCOVERY_SERVER','ROS_AUTOMATIC_DISCOVERY_RANGE',
         'ROS_STATIC_PEERS','CYCLONEDDS_URI','FASTRTPS_DEFAULT_PROFILES_FILE','FASTDDS_DEFAULT_PROFILES_FILE')
SENSOR_PROC=re.compile(r'lidar|laser|sick|velodyne|ouster|hesai|livox|urg_node|pepperl|r2000|realsense|camera|rs_cam|(?<![a-z])imu(?![a-z])|modbus|mqtt|mosquitto|socketcan|canopen',re.I)
ROS_PROBE=r"""
import json,os,re,time
import rclpy
rclpy.init(args=[])
me='rfi_probe_%d'%os.getpid()
n=rclpy.create_node(me,start_parameter_services=False,enable_rosout=False)
seen=-1;stable=0;end=time.monotonic()+5
while time.monotonic()<end and stable<3:
    time.sleep(0.5)
    c=len(n.get_node_names_and_namespaces());stable=stable+1 if c==seen and c>1 else 0;seen=c
full=lambda ns,name:(ns.rstrip('/')+'/'+name)
nodes=sorted({full(ns,name) for name,ns in n.get_node_names_and_namespaces() if name!=me})
pat=re.compile(r'sensor_msgs/|scan|lidar|laser|point|cloud|image|camera|imu|range|odom',re.I)
noise=re.compile(r'/_action/|/transition_event$|/debug/|/metadata$|/extrinsics/')
data=re.compile(r'sensor_msgs/msg/(LaserScan|PointCloud2|Image|CompressedImage|Imu|Range|CameraInfo)$|LaserScan$')
topics=[]
all_topics=n.get_topic_names_and_types()
rank=lambda x:(0 if any(data.search(t) for t in x[1]) else 2 if noise.search(x[0]) else 1,x[0])
for name,types in sorted(all_topics,key=rank):
    if not any(pat.search(t) for t in types) and not pat.search(name): continue
    pubs=sorted({full(i.node_namespace,i.node_name) for i in n.get_publishers_info_by_topic(name)})
    topics.append({'name':name,'types':types,'publishers':pubs,'subscribers':n.count_subscribers(name)})
    if len(topics)>=200: break
print('RFI_JSON'+json.dumps({'nodes':nodes[:300],'topics':topics,'topic_total':len(all_topics)}))
n.destroy_node();rclpy.shutdown()
"""


DEV_NODE=re.compile(r'/dev/(?:video\d+|hidraw\d+|ttyUSB\d+|ttyACM\d+|bus/usb/\d+/\d+)$')
CONFIG_ARG=re.compile(r'(/[^\s=,:]+\.(?:ya?ml|json|toml|ini|conf|cfg|xml))$')


def device_users(usb, errors):
    """Which process has which USB device node open. Only reads the /proc/<pid>/fd symlinks; no device is opened."""
    owner={}
    for u in usb or []:
        for n in u.get('nodes') or []: owner[n]=u['path']
        if u.get('busnum') is not None and u.get('devnum') is not None: owner['/dev/bus/usb/%03d/%03d'%(u['busnum'],u['devnum'])]=u['path']
    out={}
    for d in Path('/proc').glob('[0-9]*'):
        try: fds=list((d/'fd').iterdir())
        except OSError: continue
        for f in fds[:4096]:
            try: t=os.readlink(f)
            except OSError: continue
            if DEV_NODE.match(t) and t in owner: out.setdefault((int(d.name),owner[t]),set()).add(t)
    return [dict(pid=pid,usb=path,nodes=sorted(n)[:8]) for (pid,path),n in sorted(out.items())]


def ros_processes(errors, also=()):
    import pwd
    rows=[]; envs=[]; server_ids=[]
    for d in sorted(Path('/proc').glob('[0-9]*'),key=lambda x:int(x.name)):
        try:
            raw=(d/'cmdline').read_bytes()
        except OSError:
            continue
        args=[a for a in raw.decode('utf-8','replace').split('\0') if a]
        if not args: continue
        if 'discovery' in os.path.basename(args[0]) or args[1:2]==['discovery']:
            for i,a in enumerate(args[:-1]):
                if a in ('-i','--server-id') and args[i+1].isdigit(): server_ids.append(int(args[i+1]))
        ros='--ros-args' in args
        base=lambda a: os.path.basename(a.split(' ',1)[0])[:80]
        head=' '.join(base(a) for a in args[:3] if not a.startswith('-'))
        uses=int(d.name) in also
        if not ros and not uses and not SENSOR_PROC.search(head): continue
        try:
            uid=d.stat().st_uid
            try: user=pwd.getpwuid(uid).pw_name
            except KeyError: user=str(uid)
        except OSError:
            user=None
        exe=base(args[0])
        if re.fullmatch(r'python[0-9.]*',exe) and len(args)>1: exe=base(args[1])
        node=next((a.split(':=',1)[1] for a in args if a.startswith('__node:=')),None)
        ns=next((a.split(':=',1)[1] for a in args if a.startswith('__ns:=')),None)
        params=[args[i+1] for i,a in enumerate(args[:-1]) if a=='--params-file']
        for a in args[1:]:   # other configuration files named on the command line
            m=CONFIG_ARG.search(a)
            if m and m.group(1) not in params and len(params)<64: params.append(m.group(1))
        rows.append(dict(pid=int(d.name),user=user,exe=exe,ros=ros,uses_device=uses,node=node,namespace=ns,params_files=params[:64],cmd=' '.join(args)[:400],args=args))
        if ros:
            try:
                env=dict(x.split('=',1) for x in (d/'environ').read_bytes().decode('utf-8','replace').split('\0') if '=' in x)
                envs.append({k:env[k] for k in ROS_ENV if k in env})
            except OSError:
                pass
        if len(rows)>=200:
            errors.append('process list capped at 200'); break
    return rows, envs, server_ids


SECRET_KEY=re.compile(r'passw|passphrase|secret|token|credential|private_key|api_?key|auth',re.I)
SPEC_KEY=re.compile(r'frame|angle|range|resol|fps|rate|freq|profile|width|height|host|(?<![a-z])ip(?![a-z])|addr|port|serial|model|type|baud|device|topic|min|max|skip|interval|channel|enable|filter|fov|mode|time',re.I)


def yaml_params(text):
    """Yield (owning node section, dotted parameter name, value text) from a ROS 2 parameter file, line based (no YAML library)."""
    stack=[]; sec=None; sec_indent=-1; base=-1
    for line in text.splitlines():
        body=re.sub(r'\s+#.*$','',line).rstrip()
        if not body.strip() or body.lstrip().startswith('#'): continue
        indent=len(body)-len(body.lstrip())
        if indent<=sec_indent: sec=None; sec_indent=-1
        stack=[x for x in stack if x[0]<indent]
        item=re.match(r'\s*-\s*(.*)$',body)
        if item:
            if sec is not None and stack and stack[-1][0]>base: yield sec,'.'.join(x[1] for x in stack if x[0]>base),item.group(1).strip(),True
            continue
        m=re.match(r'\s*["\']?([^"\':]+)["\']?\s*:\s*(.*)$',body)
        if not m: continue
        k,v=m.group(1).strip(),m.group(2).strip()
        if k=='ros__parameters' and not v:
            if stack: sec=stack[-1][1]; sec_indent=stack[-1][0]; base=indent
            continue
        if v=='' or v in ('|','>'):
            stack.append((indent,k)); continue
        if sec is not None and indent>base:
            yield sec,'.'.join([x[1] for x in stack if x[0]>base]+[k]),v,False


def sensor_params(p, cache, parsed, hot=()):
    """Configured parameters of a sensor-like node: its own section of the files it was started with, plus -p overrides."""
    wild=('/**','**','*','/*'); container=p['exe'].startswith('component_container')
    if not container and not p.get('uses_device') and not SENSOR_PROC.search(p['exe']+' '+(p['node'] or '')): return None
    own={p['node'],p['exe']}; rows={}
    for f in p['params_files']:
        if not cache.get(f): continue
        if f not in parsed: parsed[f]=list(yaml_params(cache[f]))
        for sec,k,v,is_item in parsed[f]:
            leaf=sec.strip('/').split('/')[-1]
            if container:
                if not SENSOR_PROC.search(leaf) and (f,sec) not in hot: continue
            elif sec not in wild and leaf not in own: continue
            key=(None if sec in wild or not container else sec,k)
            if is_item: rows[key]=(rows.get(key,'')+', '+v).lstrip(', ')
            else: rows[key]=v
    args=p['args']
    for i,a in enumerate(args[:-1]):
        if a in ('-p','--param') and ':=' in args[i+1]:
            k,v=args[i+1].split(':=',1); rows[(None,k)]=v
    out=[dict(section=sec,name=k,value='(hidden)' if SECRET_KEY.search(k) else v[:120]) for (sec,k),v in rows.items()]
    out.sort(key=lambda r:(not SPEC_KEY.search(r['name']),))
    shown=[]; per={}
    for r in out:   # cap per node section, so one busy component cannot push another sensor's settings out
        per[r['section']]=per.get(r['section'],0)+1
        if per[r['section']]<=40 and len(shown)<600: shown.append(r)
    return dict(total=len(out),shown=shown) if out else None


def ip_clues(procs, ips, errors):
    """Where does each observed peer IP appear: process arguments or the parameter files they were started with."""
    unreadable=set(); cache={}; wild=('/**','**','*','/*')
    def sections(text):
        """Yield (line number, line, owning node section) using the key that holds ros__parameters."""
        stack=[]; sec=None; sec_indent=-1
        for no,line in enumerate(text.splitlines(),1):
            body=line.split('#',1)[0].rstrip()
            if body.strip():
                indent=len(body)-len(body.lstrip())
                m=re.match(r'\s*["\']?([^"\':]+)["\']?\s*:\s*$',body)
                if indent<=sec_indent: sec=None; sec_indent=-1
                stack=[x for x in stack if x[0]<indent]
                if m and m.group(1).strip()=='ros__parameters':
                    if stack: sec=stack[-1][1]; sec_indent=stack[-1][0]
                elif m: stack.append((indent,m.group(1).strip()))
            yield no,line,sec
    pats={ip:re.compile(r'(?<![0-9.])'+re.escape(ip)+r'(?![0-9.])') for ip in ips}
    anyip=re.compile(r'(?<![0-9.])(?:'+'|'.join(re.escape(ip) for ip in ips)+r')(?![0-9.])') if ips else None; found={}; parsed={}
    for p in procs:
        hits=[]
        for a in p['args']:
            for ip,pat in pats.items():
                if pat.search(a): hits.append(dict(ip=ip,source='cmdline',line=None,text=a[:160]))
        for f in p['params_files']:
            if f not in cache:
                text=None
                for cand in (os.path.join('/proc',str(p['pid']),'root',f.lstrip('/')),f):
                    try:
                        with open(cand,'r',errors='replace') as h: text=h.read(262144)
                        break
                    except OSError:
                        continue
                cache[f]=text
            if cache[f] is None:
                unreadable.add(f); continue
            own={p['node'],p['exe']}; container=p['exe'].startswith('component_container')
            if f not in found:   # scan each file once, however many processes share it
                found[f]=[(no,line.strip()[:160],sec,m.group(0)) for no,line,sec in sections(cache[f]) for m in (anyip.finditer(line) if anyip else ())]
            for no,text,sec,ip in found[f]:
                if sec is not None and sec not in wild and not container and sec.strip('/').split('/')[-1] not in own:
                    continue  # a shared file: this line configures a different node
                hits.append(dict(ip=ip,source=f,line=no,text=text,section=None if sec in wild else sec))
        p['params']=sensor_params(p,cache,parsed,{(f,x[2]) for f in p['params_files'] for x in found.get(f,())})
        seen=set(); uniq=[]
        for h in hits:
            k=(h['ip'],h.get('section'),h['source'],h['text'])
            if k not in seen: seen.add(k); uniq.append(h)
        p['ip_hits']=uniq[:40]
        del p['args']
    return sorted(unreadable)


def config_search(procs, tokens, errors, usb=(), node_names=(), budget=4.0):
    """Look for still-unexplained device identifiers (camera serials, IPs, usb_port_id values) in the configuration, launch and
    udev-rule files around the running nodes' parameter files. Composable nodes often get their settings from a launch file or
    a sibling file that is on no command line. Read-only; bounded by file count, size and time."""
    info=dict(roots=[],files=0,stopped=None)
    if not tokens: return [],info
    start=time.monotonic(); roots=[]; seen_files=set()
    extra=[]
    def add(r,to=None):
        to=roots if to is None else to
        if r.count('/')>=3 and r not in roots and r not in extra and os.path.isdir(r): to.append(r)
    import glob
    for p in procs:
        for f in p['params_files']:
            seen_files.add(f); d=os.path.dirname(f)
            add(os.path.dirname(d)); add(d)
            m=re.match(r'(.*/share/[^/]+)/',f)
            if m: add(m.group(1))
            m=re.match(r'(.*)/generated_params/',f)
            if m:
                add(m.group(1))
                for part in m.group(1).strip('/').split('/'):
                    for g in glob.glob('/opt/ros/*/share/'+glob.escape(part)): add(g)
        m=re.match(r'(.*)/lib/([^/]+)/[^/]+$',next((a for a in p.get('cmd','').split(' ') if a.startswith('/')),''))
        if m: add(m.group(1)+'/share/'+m.group(2),extra)
    extra.sort(key=lambda r:not re.search(r'bringup|launch|camera|realsense|sensor',r))
    roots=roots+extra
    roots=[r for r in roots if not any(r!=o and r.startswith(o+'/') for o in roots)][:16]+[r for r in ('/etc/udev/rules.d',) if os.path.isdir(r)]
    info['roots']=roots
    port_serial={u['path']:u['serial'] for u in usb or [] if u.get('serial')}
    pat=re.compile(r'(?<![0-9A-Za-z.])(?:'+'|'.join(re.escape(t) for t in tokens)+r')(?![0-9A-Za-z.])')
    port=re.compile(r'usb_port_id\W{1,12}([0-9]+-[0-9.]+)')
    names=sorted({n.strip('/').split('/')[-1] for n in node_names if n},key=len,reverse=True)
    name_pat=re.compile(r'(?<![A-Za-z0-9_])(?:'+'|'.join(re.escape(n) for n in names)+r')(?![A-Za-z0-9_])') if names else None
    out=[]
    for root in roots:
        for base,dirs,files in os.walk(root):
            dirs[:]=[x for x in sorted(dirs) if not x.startswith('.') and x not in ('__pycache__','meshes','maps','rviz')][:60]
            if base[len(root):].count('/')>=5: dirs[:]=[]
            for name in sorted(files):
                path=os.path.join(base,name)
                if not re.search(r'\.(?:ya?ml|json|toml|ini|conf|cfg|xml|py|launch|rules|xacro)$',name) or path in seen_files: continue
                info['files']+=1
                if info['files']>1500 or time.monotonic()-start>budget:
                    info['stopped']='file or time limit'; return out,info
                try:
                    if os.path.getsize(path)>262144: continue
                    with open(path,'r',errors='replace') as h: text=h.read()
                except OSError:
                    continue
                if not pat.search(text) and not port.search(text): continue
                is_yaml=bool(re.search(r'\.ya?ml$',name)); params=list(yaml_params(text)) if is_yaml else []
                lines=text.splitlines()
                for no,line in enumerate(lines,1):
                    m=pat.search(line); token=m.group(0) if m else None
                    if not token:
                        m=port.search(line); token=port_serial.get(m.group(1)) if m else None
                    if not token: continue
                    sec=None; nearest=None; ros=False; indent=len(line)-len(line.lstrip())
                    for prev in range(no-2,-1,-1) if is_yaml else ():
                        b=lines[prev].split('#',1)[0].rstrip()
                        if not b.strip(): continue
                        ind=len(b)-len(b.lstrip()); k=re.match(r'\s*["\']?([^"\':]+)["\']?\s*:\s*$',b)
                        if not k or ind>=indent: continue
                        indent=ind; key=k.group(1).strip()
                        if key=='ros__parameters': ros=True; continue
                        if ros: sec=key; break          # the node that owns this ros__parameters block
                        if nearest is None: nearest=key
                        if ind==0: break
                    if sec is None: sec=nearest
                    guess=None
                    if name_pat and (sec is None or sec not in names):   # launch/udev text: the nearest line naming a known node
                        for k in list(range(no-1,max(-1,no-32),-1))+list(range(no,min(len(lines),no+15))):   # a name usually precedes its settings
                            g=name_pat.search(lines[k])
                            if g: guess=g.group(0); break
                    rows=[dict(name=k,value='(hidden)' if SECRET_KEY.search(k) else v[:120]) for s2,k,v,_ in params if s2==sec][:40]
                    out.append(dict(ip=token,source=path,line=no,text=line.strip()[:160],section=sec if (sec in names or not guess) else guess,
                                    section_guessed=bool(guess and sec not in names),context=[x.rstrip()[:140] for x in lines[max(0,no-4):no+3]],params=rows))
                    if len(out)>=40: info['stopped']='hit limit'; return out,info
    return out,info


def dev_links(usb):
    """Symlinks in /dev that point at a USB device node (udev names such as /dev/front_camera). readlink only."""
    owner={}
    for u in usb or []:
        for n in u.get('nodes') or []: owner[n]=u['path']
    out=[]
    for base in ('/dev','/dev/v4l/by-id','/dev/serial/by-id'):
        try: entries=sorted(os.listdir(base))[:2000]
        except OSError: continue
        for e in entries:
            p=os.path.join(base,e)
            try:
                if not os.path.islink(p): continue
                t=os.path.normpath(os.path.join(base,os.readlink(p)))
            except OSError:
                continue
            if t in owner: out.append(dict(link=p,target=t,usb=owner[t]))
    return out[:200]


def cmdline_tokens(tokens):
    """Processes of any kind whose command line carries one of the identifiers."""
    if not tokens: return []
    pat=re.compile(r'(?<![0-9A-Za-z.])(?:'+'|'.join(re.escape(t) for t in tokens)+r')(?![0-9A-Za-z.])'); out=[]
    for d in Path('/proc').glob('[0-9]*'):
        try: raw=(d/'cmdline').read_bytes().decode('utf-8','replace').replace('\0',' ')
        except OSError: continue
        for m in pat.finditer(raw):
            out.append(dict(ip=m.group(0),pid=int(d.name),text=raw[max(0,m.start()-120):m.end()+40]))
            if len(out)>=40: return out
    return out


def super_client_xml(servers, server_ids):
    """Fast DDS Discovery Server: an ordinary client only learns endpoints it matches, so topics stay hidden.
    A SUPER_CLIENT receives the whole graph. Returns (xml, description) or (None, reason)."""
    rows=[]; desc=[]
    items=[x.strip() for x in servers.split(';')]
    for idx,item in enumerate(items):
        if not item: continue
        m=re.fullmatch(r'(?:UDPv4:)?\[?([0-9.]+|localhost)\]?(?::(\d+))?',item)
        if not m: return None, f'unsupported ROS_DISCOVERY_SERVER entry: {item[:60]}'
        host='127.0.0.1' if m.group(1)=='localhost' else m.group(1); port=m.group(2) or '11811'
        sid=server_ids[0] if len(items)==1 and len(server_ids)==1 else idx
        rows.append(f'<RemoteServer prefix="44.53.{sid:02x}.5f.45.50.52.4f.53.49.4d.41"><metatrafficUnicastLocatorList><locator><udpv4>'
                    f'<address>{host}</address><port>{port}</port></udpv4></locator></metatrafficUnicastLocatorList></RemoteServer>')
        desc.append(f'{host}:{port} (id {sid})')
    if not rows: return None, 'ROS_DISCOVERY_SERVER is empty'
    xml=('<?xml version="1.0" encoding="UTF-8"?><dds><profiles xmlns="http://www.eprosima.com/XMLSchemas/fastRTPS_Profiles">'
         '<participant profile_name="rfi_super_client" is_default_profile="true"><rtps><builtin><discovery_config>'
         '<discoveryProtocol>SUPER_CLIENT</discoveryProtocol><discoveryServersList>'+''.join(rows)+
         '</discoveryServersList></discovery_config></builtin></rtps></participant></profiles></dds>')
    return xml, 'super client → '+', '.join(desc)


def ros_graph(envs, errors, server_ids=()):
    setups=sorted(str(x) for x in Path('/opt/ros').glob('*/setup.bash')) if Path('/opt/ros').is_dir() else []
    if not setups:
        return dict(available=False,error='/opt/ros/*/setup.bash not found on this host (ROS 2 may run only inside containers)')
    env={}; source='none (defaults: domain 0)'
    if envs:
        env=max(envs,key=len); source='running ROS process environment'
    else:
        for f in ('~/.bashrc','~/.profile','/etc/environment'):
            text=read(os.path.expanduser(f)) or ''
            for k,v in re.findall(r'^\s*(?:export\s+)?('+'|'.join(ROS_ENV)+r')=["\']?([^"\'\s#;$]+)',text,re.M):
                env[k]=v
            if env: source=f; break
    setup=next((x for x in setups if env.get('ROS_DISTRO') and '/'+env['ROS_DISTRO']+'/' in x),setups[-1])
    base={k:v for k,v in os.environ.items() if k in ('HOME','USER','LOGNAME','PATH','LANG')}
    base.update(env); base['PYTHONDONTWRITEBYTECODE']='1'; base.setdefault('ROS_LOG_DIR','/tmp')
    out=dict(available=True,setup=setup,env=env,env_source=source,discovery='simple (multicast)')
    profile=None
    if env.get('ROS_DISCOVERY_SERVER') and 'fastrtps' in env.get('RMW_IMPLEMENTATION','rmw_fastrtps_cpp'):
        xml,desc=super_client_xml(env['ROS_DISCOVERY_SERVER'],list(server_ids))
        out['discovery']=desc if xml else 'discovery server client (topics may be hidden): '+desc
        if xml:
            import tempfile
            fd,profile=tempfile.mkstemp(prefix='rfi_super_client_',suffix='.xml')
            with os.fdopen(fd,'w') as h: h.write(xml)
            base.pop('ROS_DISCOVERY_SERVER',None); base['FASTRTPS_DEFAULT_PROFILES_FILE']=profile; base['FASTDDS_DEFAULT_PROFILES_FILE']=profile
    def probe(e):
        try:
            r=subprocess.run(['bash','-c','source "$1" >/dev/null 2>&1 || exit 97; exec python3 -B -c "$2"','rfi',setup,ROS_PROBE],
                             stdout=subprocess.PIPE,stderr=subprocess.PIPE,stdin=subprocess.DEVNULL,text=True,errors='replace',timeout=15,env=e)
        except (OSError,subprocess.TimeoutExpired) as x:
            return None,str(x)[:300]
        m=re.search(r'^RFI_JSON(.*)$',r.stdout,re.M)
        if r.returncode!=0 or not m: return None,(r.stderr.strip()[-400:] or f'exit {r.returncode}')
        return json.loads(m.group(1)),None
    try:
        data,err=probe(base)
        if data is None and profile:
            # Super client could not start here; fall back to the robot's own settings (topics may be hidden).
            errors.append('super client graph query failed, retried as ordinary client: '+err[-200:])
            out['discovery']='discovery server client (super client failed; topics may be hidden)'
            plain=dict(base,**{k:env[k] for k in ('ROS_DISCOVERY_SERVER','FASTRTPS_DEFAULT_PROFILES_FILE','FASTDDS_DEFAULT_PROFILES_FILE') if k in env})
            for k in ('FASTRTPS_DEFAULT_PROFILES_FILE','FASTDDS_DEFAULT_PROFILES_FILE'):
                if k not in env: plain.pop(k,None)
            data,err=probe(plain)
    finally:
        if profile:
            try: os.unlink(profile)
            except OSError: pass
    if data is None:
        out.update(available=False,error=err); return out
    out.update(data)
    return out


def own_ips():
    out=set()
    for a in ip_json(['addr','show'],[]) or []:
        for i in a.get('addr_info') or []:
            if i.get('local'): out.add(i['local'])
    return out


def identify(diagnostic_endpoint=None):
    start=time.monotonic(); errors=[]
    usb=usb_inventory(errors)
    users=device_users(usb,errors)
    procs,envs,server_ids=ros_processes(errors,{x['pid'] for x in users})
    serials=sorted({u['serial'] for u in usb or [] if u.get('serial') and re.fullmatch(r'[0-9A-Za-z]{8,32}',u['serial']) and not u['path'].startswith('usb')})
    skip={diagnostic_endpoint[2].replace('::ffff:','')} if diagnostic_endpoint else set()
    ips=set()
    for s in parse_ss(run(['ss','-H','-O','-t','-n','-e'],errors),'TCP',errors) or []:
        ips.add(str(s['peer']['ip']).replace('::ffff:',''))
    for n in ip_json(['neigh','show'],errors) or []:
        if n.get('dst'): ips.add(n['dst'])
    def usable(x):
        try:
            a=ipaddress.ip_address(x)
            return a.version==4 and not a.is_loopback and not a.is_unspecified and x not in skip
        except ValueError:
            return False
    ips=sorted(filter(usable,ips),key=lambda x:tuple(map(int,x.split('.'))))[:200]
    unreadable=ip_clues(procs,ips+serials,errors)
    graph=ros_graph(envs,errors,server_ids)
    claimed={h['ip'] for p in procs for h in p.get('ip_hits',())}; mine=own_ips()
    open_tokens=[t for t in serials+ips if t not in claimed and t not in mine]
    config_hits,config_info=config_search(procs,open_tokens,errors,usb,graph.get('nodes') or [])
    return dict(version=VERSION,timestamp=stamp(),hostname=socket.gethostname(),uid=os.geteuid(),sudo=sudo_state(),candidate_ips=ips,usb_serials=serials,device_users=users,dev_links=dev_links(usb),cmdline_hits=cmdline_tokens(serials),config_hits=config_hits,config_search=config_info,processes=procs,
                unreadable_params_files=unreadable,graph=graph,errors=errors,collection_wall_ms=round((time.monotonic()-start)*1000,1),
                note='Processes are found by command line (--ros-args or sensor-like names); no root needed. IP clues are text matches in process '
                     'arguments and readable --params-file files, not proof of which socket a process owns. Graph query starts one short-lived '
                     'ROS 2 node (no publishers/subscribers) with the environment shown; a wrong domain ID or RMW shows an empty graph.')


SICK_OUI='00:06:77'
SICK_VARS=((13,'type_code'),(17,'device_name'),(3,'serial_number'),(4,'firmware_version'),(14,'order_number'),(18,'project_name'))


def cola2_read(sock):
    head=b''
    while len(head)<8:
        c=sock.recv(8-len(head))
        if not c: raise OSError('connection closed by device')
        head+=c
    if head[:4]!=b'\x02\x02\x02\x02': raise OSError('unexpected reply header')
    size=struct.unpack('>I',head[4:])[0]
    if not 10<=size<=4096: raise OSError('unexpected reply length %d'%size)
    body=b''
    while len(body)<size:
        c=sock.recv(size-len(body))
        if not c: raise OSError('connection closed by device')
        body+=c
    # body: hub, noc, session id (BE), request id (BE), type, mode, error code (BE), data
    return dict(session=struct.unpack('>I',body[2:6])[0],request=struct.unpack('>H',body[6:8])[0],type=chr(body[8]),mode=chr(body[9]),
                error=struct.unpack('>H',body[10:12])[0] if size>=12 else 0,data=body[12:])


def cola2_identity(ip, port=2122, timeout=2.0):
    """Ask one SICK safety scanner who it is over CoLa2: open a session, read six identity variables, close the session.
    Only read-by-index requests are sent; nothing is written and no method is invoked."""
    def telegram(session,req,kind,mode,data=b''):
        return b'\x02\x02\x02\x02'+struct.pack('>IBBIH',10+len(data),0,0,session,req)+kind+mode+data
    out=dict(ip=ip,port=port,ok=False); session=None; req=1
    try:
        sock=socket.create_connection((ip,port),timeout=timeout)
    except OSError as e:
        out['error']='connect: '+str(e)[:120]; return out
    try:
        sock.settimeout(timeout)
        sock.sendall(telegram(0,req,b'O',b'X',b'\x3c\x00\x00\x00\x01'))   # heartbeat timeout 60 s, client id 1 (same values as SICK's driver)
        r=cola2_read(sock)
        if (r['type'],r['mode'])!=('O','A'): raise OSError('session refused (%s%s, code %d)'%(r['type'],r['mode'],r['error']))
        session=r['session']
        for index,name in SICK_VARS:
            req+=1
            sock.sendall(telegram(session,req,b'R',b'I',struct.pack('<H',index)))
            r=cola2_read(sock)
            if (r['type'],r['mode'])!=('R','A') or len(r['data'])<2:
                out.setdefault('unread',[]).append('%s (%s%s, code %d)'%(name,r['type'],r['mode'],r['error'])); continue
            n=struct.unpack('<H',r['data'][:2])[0]
            out[name]=''.join(chr(c) if 32<=c<127 else '?' for c in r['data'][2:2+min(n,64)]).strip() or None
        out['ok']=bool(out.get('type_code') or out.get('device_name'))
        code=out.get('type_code') or ''
        if len(code)>=14:
            out['protective_range_m']={'30':3.0,'40':4.0,'55':5.5,'90':9.0}.get(code[10:12])
            out['interface']={'ZA':'EFI-pro','AA':'EFI-pro','IZ':'EtherNet/IP','PZ':'PROFINET','LZ':'PROFINET','AN':'Ethernet (non-safe)','AZ':'Ethernet (non-safe)','EN':'Ethernet (non-safe)'}.get(code[12:14])
    except (OSError,struct.error) as e:
        out['error']=str(e)[:160]
    finally:
        if session is not None:
            try:
                sock.sendall(telegram(session,req+1,b'C',b'X')); cola2_read(sock); out['session_closed']=True
            except (OSError,struct.error):
                out['session_closed']=False
        try: sock.close()
        except OSError: pass
    return out


def lidar_info():
    """Explicit operator action. Targets are chosen here, never by the caller: neighbours on physical Ethernet whose MAC is SICK's."""
    start=time.monotonic(); errors=[]
    targets=[]; skipped=[]
    plc={str(x['peer']['ip']).replace('::ffff:','') for x in parse_ss(run(['ss','-H','-O','-t','-n','-e'],errors),'TCP',errors) or [] if x['peer'].get('port')==502}
    for n in ip_json(['neigh','show'],errors) or []:
        ip=n.get('dst') or ''; mac=(n.get('lladdr') or '').lower()
        if not mac.startswith(SICK_OUI) or not re.fullmatch(r'\d+\.\d+\.\d+\.\d+',ip): continue
        if 'FAILED' in (n.get('state') or []) or not (ROOT/str(n.get('dev'))/'device').exists(): continue
        if ip in plc:
            skipped.append(dict(ip=ip,reason='Modbus (port 502) device, not a scanner')); continue
        if ip not in targets: targets.append(ip)
    targets.sort(key=lambda x:tuple(map(int,x.split('.'))))
    devices=[]
    for ip in targets[:4]:
        if time.monotonic()-start>15:
            devices.append(dict(ip=ip,port=2122,ok=False,error='skipped: time budget used up')); continue
        devices.append(cola2_identity(ip))
    return dict(version=VERSION,timestamp=stamp(),hostname=socket.gethostname(),targets=targets,skipped=skipped,devices=devices,errors=errors,
                collection_wall_ms=round((time.monotonic()-start)*1000,1),
                note='Opens one short CoLa2 TCP session (port 2122) to each SICK device in the neighbour table, reads identity variables by index '
                     '(type code, device name, serial, firmware, order number, project name) and closes the session. Nothing is written to the device. '
                     'Devices that are not safety scanners (e.g. a Flexi Soft gateway) may refuse the connection.')


USB_LINE=re.compile(r'^(\S+)\s.*?\busb (\d+-\d+(?:\.\d+)*): (.*)$')
USB_KIND=(('disconnect',r'USB disconnect'),('reset',r'^reset .*USB device'),('new',r'^new .*USB device'),
          ('error',r'error -\d+|timed? ?out|not accepting address|unable to enumerate|over.?current|device not responding|descriptor read'))
USB_CAP=400

def usb_events(errors, lines=None):
    # Kernel messages of this boot that name a USB port ("usb 2-1: ..."), grouped by port. Read-only journal query.
    if lines is None:
        raw=run(['journalctl','-b','-k','-n',str(USB_CAP),'--no-pager','-o','short-iso','--grep=usb [0-9]+-[0-9.]+: '],errors,timeout=4)
        if raw is None: return dict(readable=False,devices={},lines=0,truncated=False)
        lines=raw.splitlines()
    now=datetime.datetime.now(datetime.timezone.utc); devices={}; seen=0; oldest=None
    for line in lines:
        m=USB_LINE.match(line)
        if not m: continue
        seen+=1; ts,path,msg=m.groups()
        try: when=datetime.datetime.strptime(ts,'%Y-%m-%dT%H:%M:%S%z'); recent=(now-when).total_seconds()<=86400
        except ValueError: recent=True
        if oldest is None: oldest=ts
        d=devices.setdefault(path,dict(disconnect=0,reset=0,new=0,error=0,recent=dict(disconnect=0,reset=0,new=0,error=0),last=None,last_lines=[],product=None))
        pm=re.match(r'Product: (.+)',msg)
        if pm: d['product']=pm.group(1).strip()[:80]
        for kind,pattern in USB_KIND:
            if re.search(pattern,msg,re.I):
                d[kind]+=1
                if recent: d['recent'][kind]+=1
                if kind!='new' or d['disconnect'] or d['reset']:
                    d['last']=ts; d['last_lines']=(d['last_lines']+[(ts+' '+msg)[:200]])[-4:]
                break
    # readable=False when the journal answered but showed no USB line at all: usually no permission to read kernel messages.
    return dict(readable=seen>0,devices=devices,lines=seen,truncated=len(lines)>=USB_CAP,oldest=oldest,
                note='Current boot, newest %d kernel lines that name a USB port. "recent" counts the last 24 h. A driver may reset its own camera once at start-up.'%USB_CAP)


def logs(units):
    errors=[]
    # Separate explicit action. No follow, no changes to journald, bounded time and lines.
    base=['journalctl','-b','--since','-24h','-n','200','--no-pager','-o','short-iso']
    patterns={
        'ethernet':r'link.*(?:up|down)|carrier|NETDEV WATCHDOG|NIC.*(?:error|reset)',
        'usb':r'usb.*(?:disconnect|reset|error|new .*device|over.current|unable|not accepting|timeout)|xhci.*(?:error|reset|timeout)',
        'can':r'\bcan[0-9]+\b|bus.off|error.passive|error.warning|mcp25|m_can|peak_usb|gs_usb|flexcan|socketcan'
    }
    groups={}
    # A single bounded kernel query, then classify locally. grep is applied before -n.
    raw=run(base+['-k','--grep='+('|'.join('(?:'+p+')' for p in patterns.values())), '--case-sensitive=no'],errors,timeout=4)
    kernel=raw.splitlines() if raw is not None else None
    for name,pattern in patterns.items():
        groups[name]=[x for x in kernel if re.search(pattern,x,re.I)] if kernel is not None else None
    driver={u:run(base+['-u',u],errors,timeout=4) for u in units}
    event_patterns={
        'Ethernet link down':('ethernet',r'link.*down|carrier.*(?:lost|down)'),
        'USB disconnect':('usb',r'usb.*disconnect'),
        'USB reset':('usb',r'usb.*reset'),
        'USB protocol/timeout':('usb',r'error -71|error -110|timeout'),
        'USB over-current':('usb',r'over.current'),
        'CAN bus-off':('can',r'bus.off'),
        'CAN error-passive':('can',r'error.passive'),
        'CAN error-warning':('can',r'error.warning')}
    event_counts={name:sum(bool(re.search(pattern,line,re.I)) for line in groups[group]) if groups[group] is not None else None for name,(group,pattern) in event_patterns.items()}
    return dict(timestamp=stamp(),kernel=kernel,groups=groups,event_counts=event_counts,driver=driver,errors=errors,usb_events=usb_events(errors),
                note='Current boot; last 24h; at most 200 matching kernel lines total, 200 per selected driver unit. Permission/retention/truncation limits apply. No match does not prove no incident.')



if __name__ == '__main__':
    import select
    try: os.nice(19)
    except OSError: pass
    os.environ['PYTHONDONTWRITEBYTECODE']='1'
    ssh_endpoint=None
    try:
        peer,pp,local,lp=os.environ['SSH_CONNECTION'].split()
        ssh_endpoint=(local,int(lp),peer,int(pp))
    except (KeyError,ValueError): pass
    print(json.dumps({'ready':True,'version':VERSION}),flush=True)
    count=0; started=0.; last=-1e9
    fd=sys.stdin.fileno(); pending=b''
    while True:
        # Read the descriptor directly: a buffered readline() would swallow a second line that arrived in the same
        # packet (the sudo line plus the action), and select() would then wait for input that is already here.
        while pending is not None and b'\n' not in pending:
            chunk=os.read(fd,4096) if len(pending)<4096 and select.select([fd],[],[],90)[0] else b''
            pending=pending+chunk if chunk else None
        if pending is None: break
        raw,pending=pending.split(b'\n',1)
        action=raw.decode('utf-8','replace').strip()
        if action.startswith('sudo '):
            # Operator opted in. The password arrives over the SSH channel only and stays in this process's memory.
            import base64
            try: pw=base64.b64decode(action[5:].strip() or b'').decode('utf-8')
            except ValueError: pw=''
            SUDO.update(requested=True,password=pw or None,ok=None,error=None); continue
        now=time.monotonic()
        continuation=action in ('sample','measure-end')
        if action=='quit': break
        if action not in ('snapshot','logs','identify','traffic','lidar-info','measure-start','sample','measure-end'):
            print(json.dumps({'error':'unsupported action'}),flush=True); continue
        if now-last < (0.85 if continuation else 2.0):
            print(json.dumps({'error':'request interval too short'}),flush=True); continue
        if continuation:
            if now-started>30 or not (1<=count<=5) or (action=='sample' and count>=5) or (action=='measure-end' and count!=5):
                print(json.dumps({'error':'measurement sequence invalid or expired'}),flush=True); continue
            count+=1
        elif action=='measure-start': count=1; started=now
        else: count=0
        try:
            data=logs([]) if action=='logs' else identify(ssh_endpoint) if action=='identify' else traffic(ssh_endpoint) if action=='traffic' else lidar_info() if action=='lidar-info' else snapshot(diagnostic_endpoint=ssh_endpoint, light=action=='sample', process_info=action in ('snapshot','measure-end'))
            if action=='measure-end' or (action in ('measure-start','sample') and data['collection_wall_ms']>500): count=0
            print(json.dumps(data,ensure_ascii=True,allow_nan=False,separators=(',',':')),flush=True)
        except Exception as e:
            print(json.dumps({'error':str(e)[:300]},ensure_ascii=True),flush=True); count=0
        finally: last=time.monotonic()
