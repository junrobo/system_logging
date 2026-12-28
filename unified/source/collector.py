#!/usr/bin/env python3
"""Robot Field Diagnostic Tool v3.1 — on-demand, read-only Linux inspection.
Python 3.8+; standard library only. No packet capture, probes or ROS/DDS nodes.
"""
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
            for r in sorted(rows,key=lambda v:len(v['path']),reverse=True):
                if r['path'] in parts:
                    r['nodes'].append((c.name if cls=='net' else '/dev/'+c.name)); break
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
    owner=['-p'] if process_info and not light else []
    tcp=parse_ss(run(['ss','-H','-O','-t','-a','-n','-i','-m','-e']+owner,errors), 'TCP',errors)
    tcp_time=time.monotonic()
    if tcp is not None and diagnostic_endpoint:
        addr,port,peer,peerport=diagnostic_endpoint
        norm=lambda x: str(x).replace('::ffff:', '')
        tcp=[s for s in tcp if not (norm(s['local']['ip'])==norm(addr) and s['local']['port']==port and norm(s['peer']['ip'])==norm(peer) and s['peer']['port']==peerport)]
    udp=parse_ss(run(['ss','-H','-O','-u','-a','-n','-m','-e']+owner,errors), 'UDP',errors)
    snmp=proto_stats('/proc/net/snmp')
    uptime=read('/proc/uptime')
    return dict(version=VERSION, light=light, timestamp=stamp(), monotonic_s=time.monotonic(), iface_sample_s=iface_time, tcp_sample_s=tcp_time, process_info=process_info and not light,
                hostname=socket.gethostname(), boot_id=read('/proc/sys/kernel/random/boot_id'),
                network_namespace=os.readlink('/proc/self/ns/net'), uid=os.geteuid(),
                uptime_s=float(uptime.split()[0]) if uptime else None, interfaces=ifaces,
                neighbors=neighbors, routes=routes,tcp=tcp,udp=udp,usb=usb,can=can,can_details=can_details and not light,
                udp_counters=snmp.get('Udp') if snmp is not None else None,
                tcp_counters=snmp.get('Tcp') if snmp is not None else None,softnet=softnet(),
                errors=errors,collection_wall_ms=round((time.monotonic()-start)*1000,1),
                python_cpu_ms=round((time.process_time()-cpu)*1000,1),
                limitations=['Current network namespace only; primary IPv4 and IPv6 metadata only; secondary IPv4 may be omitted. Process ownership lookup disabled in portable mode.',
                             'The current diagnostic SSH socket is excluded from the TCP list; interface counters still include SSH traffic.',
                             'Neighbor cache is not a live device inventory.',
                             'UDP sockets do not establish sensor data reception; queue/drop are not throughput.',
                             'TCP received bytes are socket-level evidence, not valid sensor payload or ROS publication. If kernel/iproute2 omits this field, result is unknown.',
                             'Counter resets, socket recreation, and historical timing are not inferred.',
                             'USB enumeration is not streaming proof. USB device files are never opened.',
                             'CAN RX counters are interface-wide; cannot identify individual CAN nodes or prove payload validity. Detailed CAN state/bitrate disabled by default because driver getters may access hardware.',
                             'Read-only kernel queries still consume resources; driver-specific statistic getters may access hardware. No zero-impact guarantee.'])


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
    return dict(timestamp=stamp(),kernel=kernel,groups=groups,event_counts=event_counts,driver=driver,errors=errors,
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
    while select.select([sys.stdin],[],[],90)[0]:
        line=sys.stdin.readline(128)
        if not line: break
        action=line.strip()
        now=time.monotonic()
        continuation=action in ('sample','measure-end')
        if action=='quit': break
        if action not in ('snapshot','logs','measure-start','sample','measure-end'):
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
            data=logs([]) if action=='logs' else snapshot(diagnostic_endpoint=ssh_endpoint, light=action=='sample')
            if action=='measure-end' or (action in ('measure-start','sample') and data['collection_wall_ms']>500): count=0
            print(json.dumps(data,ensure_ascii=True,allow_nan=False,separators=(',',':')),flush=True)
        except Exception as e:
            print(json.dumps({'error':str(e)[:300]},ensure_ascii=True),flush=True); count=0
        finally: last=time.monotonic()
