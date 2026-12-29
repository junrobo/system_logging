package main

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	htmlpkg "html"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

//go:embed collector.py
var collector []byte

//go:embed sysinfo.sh
var sysinfoSh []byte

//go:embed ui.html
var html []byte

const maxJSON = 8 << 20

type sshConfig struct {
	host     string
	port     int
	user     string
	password string
	sudo     bool // operator opted in: use the login password for sudo on the robot
}

type hostKeyPromptError struct {
	fingerprint string
	keyType     string
}

func (e *hostKeyPromptError) Error() string {
	return "unknown host key: " + e.fingerprint
}

type remote struct {
	mu         sync.Mutex
	root       string
	cfg        sshConfig
	client     *ssh.Client
	session    *ssh.Session
	input      io.WriteCloser
	lines      chan []byte
	timer      *time.Timer
	gen        uint64
	last       time.Time
	sudoFailed bool // sudo was rejected once; never retry in this connection (lockout policies)
}

func (r *remote) stopLocked() {
	r.gen++
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	if r.input != nil {
		r.input.Close()
		r.input = nil
	}
	if r.session != nil {
		r.session.Close()
		r.session = nil
	}
	if r.client != nil {
		r.client.Close()
		r.client = nil
	}
	r.lines = nil
}

func (r *remote) stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopLocked()
}

func (r *remote) disconnect() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopLocked()
	r.cfg = sshConfig{}
}

func (r *remote) arm() {
	r.gen++
	gen := r.gen
	if r.timer != nil {
		r.timer.Stop()
	}
	r.timer = time.AfterFunc(20*time.Second, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.gen == gen {
			r.stopLocked()
		}
	})
}

func (r *remote) receive(timeout time.Duration) ([]byte, error) {
	select {
	case b, ok := <-r.lines:
		if !ok {
			return nil, errors.New("SSH 연결이 종료되었거나 응답이 초과되었습니다")
		}
		return b, nil
	case <-time.After(timeout):
		return nil, errors.New("SSH 응답 시간 초과")
	}
}

func hostKeyAddr(host string, port int) string {
	if port == 22 {
		return host
	}
	return fmt.Sprintf("[%s]:%d", host, port)
}

func loadKnownHosts(path string) map[string]string {
	m := map[string]string{}
	b, err := os.ReadFile(path)
	if err != nil {
		return m
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 3 {
			m[fields[0]] = fields[1] + " " + fields[2]
		}
	}
	return m
}

func appendKnownHost(path, addr, keyType, keyB64 string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = fmt.Fprintf(f, "%s %s %s\n", addr, keyType, keyB64)
	return err
}

func loadDefaultSigners() []ssh.Signer {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	var signers []ssh.Signer
	for _, name := range []string{"id_ed25519", "id_rsa", "id_ecdsa"} {
		b, err := os.ReadFile(filepath.Join(home, ".ssh", name))
		if err != nil {
			continue
		}
		if s, err := ssh.ParsePrivateKey(b); err == nil {
			signers = append(signers, s)
		}
	}
	return signers
}

func (r *remote) dialSSH(cfg sshConfig, trustNew bool) (*ssh.Client, error) {
	if cfg.host == "" || cfg.user == "" {
		return nil, errors.New("로봇 IP와 계정을 먼저 입력하고 연결하세요")
	}
	knownPath := filepath.Join(r.root, "config", "known_hosts")
	known := loadKnownHosts(knownPath)
	addrKey := hostKeyAddr(cfg.host, cfg.port)

	var auths []ssh.AuthMethod
	if cfg.password != "" {
		pw := cfg.password
		auths = append(auths, ssh.Password(pw))
		auths = append(auths, ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
			ans := make([]string, len(questions))
			for i := range questions {
				ans[i] = pw
			}
			return ans, nil
		}))
	}
	if signers := loadDefaultSigners(); len(signers) > 0 {
		auths = append(auths, ssh.PublicKeys(signers...))
	}
	if len(auths) == 0 {
		return nil, errors.New("비밀번호를 입력하거나 ~/.ssh 키가 필요합니다")
	}

	var promptErr *hostKeyPromptError
	cb := func(hostname string, remoteAddr net.Addr, key ssh.PublicKey) error {
		kType := key.Type()
		kB64 := base64.StdEncoding.EncodeToString(key.Marshal())
		sum := sha256.Sum256(key.Marshal())
		fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])

		if expected, ok := known[addrKey]; ok {
			if expected == kType+" "+kB64 {
				return nil
			}
			return fmt.Errorf("호스트 키 불일치 (%s): config/known_hosts 확인 필요", fp)
		}
		if trustNew {
			_ = appendKnownHost(knownPath, addrKey, kType, kB64)
			return nil
		}
		promptErr = &hostKeyPromptError{fingerprint: fp, keyType: kType}
		return promptErr
	}

	clientCfg := &ssh.ClientConfig{
		User:            cfg.user,
		Auth:            auths,
		HostKeyCallback: cb,
		Timeout:         8 * time.Second,
	}
	client, err := ssh.Dial("tcp", net.JoinHostPort(cfg.host, fmt.Sprint(cfg.port)), clientCfg)
	if err != nil {
		if promptErr != nil {
			return nil, promptErr
		}
		return nil, err
	}
	return client, nil
}

func (r *remote) testConnect(cfg sshConfig, trustNew bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopLocked()
	c, err := r.dialSSH(cfg, trustNew)
	if err != nil {
		return err
	}
	c.Close()
	r.cfg = cfg
	r.sudoFailed = false
	return nil
}

func (r *remote) startLocked() error {
	c, err := r.dialSSH(r.cfg, false)
	if err != nil {
		return err
	}
	sess, err := c.NewSession()
	if err != nil {
		c.Close()
		return err
	}
	in, err := sess.StdinPipe()
	if err != nil {
		sess.Close()
		c.Close()
		return err
	}
	out, err := sess.StdoutPipe()
	if err != nil {
		in.Close()
		sess.Close()
		c.Close()
		return err
	}
	var errBuf bytes.Buffer
	sess.Stderr = &errBuf

	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	w.Write(collector)
	w.Close()
	code := base64.StdEncoding.EncodeToString(z.Bytes())
	command := "python3 -I -B -u -c 'import base64,zlib;exec(zlib.decompress(base64.b64decode(\"" + code + "\")))'"

	if err := sess.Start(command); err != nil {
		in.Close()
		sess.Close()
		c.Close()
		return err
	}
	r.client = c
	r.session = sess
	r.input = in
	r.lines = make(chan []byte, 1)
	lines := r.lines
	go func() {
		defer close(lines)
		s := bufio.NewScanner(out)
		s.Buffer(make([]byte, 65536), maxJSON)
		for s.Scan() {
			b := append([]byte(nil), s.Bytes()...)
			select {
			case lines <- b:
			default:
				return
			}
		}
	}()
	b, err := r.receive(25 * time.Second)
	if err != nil {
		r.stopLocked()
		if msg := strings.TrimSpace(errBuf.String()); msg != "" {
			return fmt.Errorf("%v (%s)", err, msg)
		}
		return err
	}
	var ready struct {
		Ready bool `json:"ready"`
	}
	if json.Unmarshal(b, &ready) != nil || !ready.Ready {
		r.stopLocked()
		return errors.New("로봇 Python 진단기 시작 실패 (Python 3.8+ 필요)")
	}
	if r.cfg.sudo && !r.sudoFailed {
		// Sent inside the SSH channel only; the collector keeps it in memory for `sudo -S`.
		if _, err := io.WriteString(in, "sudo "+base64.StdEncoding.EncodeToString([]byte(r.cfg.password))+"\n"); err != nil {
			r.stopLocked()
			return err
		}
	}
	return nil
}

func (r *remote) query(action string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cont := action == "sample" || action == "measure-end"
	if !r.last.IsZero() {
		min := 2 * time.Second
		if cont {
			min = 850 * time.Millisecond
		}
		if time.Since(r.last) < min {
			return nil, errors.New("조회 간격 제한; 잠시 후 재시도")
		}
	}
	if r.session == nil {
		if cont {
			return nil, errors.New("측정 세션 종료; 처음부터 다시 실행")
		}
		if err := r.startLocked(); err != nil {
			return nil, err
		}
	}
	if r.timer != nil {
		r.timer.Stop()
		r.gen++
	}
	if _, err := io.WriteString(r.input, action+"\n"); err != nil {
		r.stopLocked()
		return nil, err
	}
	wait := 25 * time.Second
	if action == "identify" || action == "lidar-info" || action == "traffic" {
		wait = 60 * time.Second // parameter files of ~100 nodes plus the graph query are slow on a small robot computer
	}
	b, err := r.receive(wait)
	r.last = time.Now()
	if err != nil {
		r.stopLocked()
		return nil, fmt.Errorf("%v (동작: %s, 대기 %d초)", err, action, int(wait.Seconds()))
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(b, &m) != nil {
		r.stopLocked()
		return nil, errors.New("로봇 응답 JSON 오류")
	}
	if x, ok := m["error"]; ok {
		r.stopLocked()
		return nil, errors.New(string(x))
	}
	var sudo struct {
		Requested bool  `json:"requested"`
		OK        *bool `json:"ok"`
	}
	if json.Unmarshal(m["sudo"], &sudo) == nil && sudo.Requested && sudo.OK != nil && !*sudo.OK {
		r.sudoFailed = true
	}
	var wall float64
	json.Unmarshal(m["collection_wall_ms"], &wall)
	if action == "measure-start" || action == "sample" {
		if wall > 500 {
			r.stopLocked()
		} else {
			r.arm()
		}
	} else {
		r.stopLocked()
	}
	return b, nil
}

func (r *remote) runSysinfo() (string, error) {
	r.mu.Lock()
	cfg := r.cfg
	r.mu.Unlock()

	c, err := r.dialSSH(cfg, false)
	if err != nil {
		return "", err
	}
	defer c.Close()

	sess, err := c.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()

	sess.Stdin = bytes.NewReader(sysinfoSh)
	var out, errBuf bytes.Buffer
	sess.Stdout = &out
	sess.Stderr = &errBuf
	if err := sess.Run("sh -s"); err != nil && out.Len() == 0 {
		msg := strings.TrimSpace(errBuf.String())
		if msg != "" {
			return "", fmt.Errorf("sysinfo 실행 실패: %v (%s)", err, msg)
		}
		return "", err
	}
	return out.String(), nil
}

func renderSysinfoHTML(raw, source string) []byte {
	var b strings.Builder
	b.WriteString("<!doctype html><html lang=\"ko\"><head><meta charset=\"utf-8\"><title>Sysinfo Report</title>")
	b.WriteString("<style>body{font:13px/1.5 system-ui,sans-serif;background:#f3f5f8;color:#111827;margin:0;padding:24px}")
	b.WriteString(".wrap{max-width:1100px;margin:0 auto}h1{margin:0 0 4px;font-size:20px;color:#0b1f3a}")
	b.WriteString(".sub{color:#526071;font-size:12px;margin-bottom:16px}pre{background:#fff;border:1px solid #d3dbe4;border-radius:4px;padding:16px;overflow:auto;font:12px/1.45 ui-monospace,Consolas,monospace}</style></head><body><div class=\"wrap\">")
	b.WriteString("<h1>System Info Report</h1><p class=\"sub\">source: " + htmlpkg.EscapeString(source) + " · generated " + time.Now().Format("2006-01-02 15:04:05") + "</p>")
	b.WriteString("<pre>" + htmlpkg.EscapeString(raw) + "</pre></div></body></html>")
	return []byte(b.String())
}

func childEnv(root string, browser bool) []string {
	env := os.Environ()
	m := map[string]string{"TMP": filepath.Join(root, "temp"), "TEMP": filepath.Join(root, "temp"), "TMPDIR": filepath.Join(root, "temp")}
	if browser {
		m["XDG_CACHE_HOME"] = filepath.Join(root, "browser", "cache")
		m["XDG_CONFIG_HOME"] = filepath.Join(root, "browser", "config")
		m["XDG_DATA_HOME"] = filepath.Join(root, "browser", "data")
		m["XDG_STATE_HOME"] = filepath.Join(root, "browser", "state")
		m["APPDATA"] = filepath.Join(root, "browser", "appdata")
		m["LOCALAPPDATA"] = filepath.Join(root, "browser", "localappdata")
	}
	out := []string{}
	for _, v := range env {
		k, _, _ := strings.Cut(v, "=")
		if _, ok := m[strings.ToUpper(k)]; !ok {
			out = append(out, v)
		}
	}
	for k, v := range m {
		out = append(out, k+"="+v)
	}
	return out
}

func saveFile(root, prefix, ext string, b []byte) (string, error) {
	tag := make([]byte, 4)
	if _, e := rand.Read(tag); e != nil {
		return "", e
	}
	name := prefix + "_" + time.Now().Format("20060102_150405") + "_" + hex.EncodeToString(tag) + "." + ext
	p := filepath.Join(root, "reports", name)
	f, e := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return "", e
	}
	_, e = f.Write(b)
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		os.Remove(p)
		return "", e
	}
	return filepath.Join("reports", name), nil
}

func browserPath(explicit string) (string, bool) {
	if explicit != "" {
		p, e := exec.LookPath(explicit)
		if e == nil {
			return p, strings.Contains(strings.ToLower(filepath.Base(p)), "firefox")
		}
		return "", false
	}
	names := []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "microsoft-edge-stable", "firefox"}
	if runtime.GOOS == "windows" {
		names = []string{"chrome.exe", "msedge.exe", "firefox.exe"}
		for _, base := range []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)"), os.Getenv("LOCALAPPDATA")} {
			if base == "" {
				continue
			}
			for _, suffix := range []string{`Google\Chrome\Application\chrome.exe`, `Microsoft\Edge\Application\msedge.exe`, `Mozilla Firefox\firefox.exe`} {
				p := filepath.Join(base, suffix)
				if s, e := os.Stat(p); e == nil && !s.IsDir() {
					return p, strings.Contains(strings.ToLower(p), "firefox.exe")
				}
			}
		}
	}
	for _, n := range names {
		if p, e := exec.LookPath(n); e == nil {
			return p, strings.Contains(n, "firefox")
		}
	}
	return "", false
}

func launchBrowser(root, url, explicit string) (*exec.Cmd, error) {
	p, ff := browserPath(explicit)
	if p == "" {
		return nil, errors.New("지원 브라우저를 찾지 못함; --browser 경로 또는 --cli 사용")
	}
	profile := filepath.Join(root, "browser", "profile")
	if e := os.MkdirAll(profile, 0700); e != nil {
		return nil, e
	}
	var args []string
	if ff {
		args = []string{"-no-remote", "-new-instance", "-profile", profile, url}
	} else {
		args = []string{"--user-data-dir=" + profile, "--disk-cache-dir=" + filepath.Join(root, "browser", "cache"), "--no-first-run", "--no-default-browser-check", "--disable-background-networking", "--disable-sync", "--disable-extensions", "--disable-component-update", "--disable-breakpad", "--disable-crash-reporter", url}
	}
	c := exec.Command(p, args...)
	c.Env = childEnv(root, true)
	c.Dir = root
	if e := c.Start(); e != nil {
		return nil, e
	}
	return c, nil
}

func validTarget(host, user string, port int) error {
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil || ip.To4() == nil || ip.IsUnspecified() || ip.IsMulticast() {
		return errors.New("유효한 IPv4 주소 필요")
	}
	if !regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,63}$`).MatchString(user) || port < 1 || port > 65535 {
		return errors.New("SSH 계정 또는 포트(1-65535) 오류")
	}
	return nil
}

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "오류:", e)
		os.Exit(1)
	}
}

func run() error {
	host := flag.String("robot", "", "로봇 IPv4 주소 (생략 시 웹 UI에서 입력)")
	user := flag.String("user", "", "SSH 사용자 (생략 시 웹 UI에서 입력)")
	port := flag.Int("ssh-port", 22, "SSH 포트")
	cli := flag.String("cli", "", "snapshot / measure / logs / identify / traffic / lidar-info (브라우저 미사용)")
	browser := flag.String("browser", "", "기존 브라우저 실행 파일 경로")
	noBrowser := flag.Bool("no-browser", false, "브라우저 자동 실행 안 함")
	useSudo := flag.Bool("sudo", false, "--cli 모드에서 로봇의 sudo 사용 (비밀번호 없이 되는 NOPASSWD 계정만)")
	flag.Parse()

	if *cli != "" && *cli != "snapshot" && *cli != "measure" && *cli != "logs" && *cli != "identify" && *cli != "traffic" && *cli != "lidar-info" {
		return errors.New("--cli snapshot/measure/logs/identify/traffic/lidar-info 중 선택")
	}

	exe, e := os.Executable()
	if e != nil {
		return e
	}
	exe, e = filepath.EvalSymlinks(exe)
	if e != nil {
		return e
	}
	root := filepath.Dir(exe)
	for _, d := range []string{"config", "reports", "temp"} {
		if e = os.MkdirAll(filepath.Join(root, d), 0700); e != nil {
			return e
		}
	}

	r := &remote{root: root}
	defer r.stop()

	if *host != "" && *user != "" {
		if err := validTarget(*host, *user, *port); err != nil {
			return err
		}
		r.cfg = sshConfig{host: net.ParseIP(*host).To4().String(), port: *port, user: *user, sudo: *useSudo}
	}

	if *cli != "" {
		if r.cfg.host == "" || r.cfg.user == "" {
			return errors.New("--cli 모드는 --robot 및 --user 옵션이 필요합니다")
		}
		var obj map[string]any
		if *cli == "measure" {
			samples := []json.RawMessage{}
			for i := 0; i < 6; i++ {
				if i > 0 {
					time.Sleep(1050 * time.Millisecond)
				}
				a := "sample"
				if i == 0 {
					a = "measure-start"
				}
				if i == 5 {
					a = "measure-end"
				}
				b, e := r.query(a)
				if e != nil {
					fmt.Fprintln(os.Stderr, "측정 중단:", e)
					break
				}
				samples = append(samples, b)
				var s struct {
					Wall float64 `json:"collection_wall_ms"`
				}
				json.Unmarshal(b, &s)
				if s.Wall > 500 {
					break
				}
			}
			if len(samples) == 0 {
				return errors.New("측정 데이터 없음")
			}
			obj = map[string]any{"snapshot": samples[len(samples)-1], "samples": samples, "complete": len(samples) == 6}
			if len(samples) > 1 {
				obj["previous"] = samples[0]
			}
		} else {
			b, e := r.query(*cli)
			if e != nil {
				return e
			}
			obj = map[string]any{*cli: json.RawMessage(b)}
		}
		b, _ := json.MarshalIndent(obj, "", "  ")
		p, e := saveFile(root, "robot", "json", b)
		if e == nil {
			fmt.Println("저장:", filepath.Join(root, p))
		}
		return e
	}

	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return e
	}
	defer listener.Close()

	key := make([]byte, 24)
	if _, e = rand.Read(key); e != nil {
		return e
	}
	token := hex.EncodeToString(key)
	addr := listener.Addr().String()
	url := "http://" + addr + "/#token=" + token
	fmt.Println("Robot Field Inspector (Unified)\n작업 폴더:", root, "\n웹 UI:", url, "\nCtrl+C로 종료하세요.")

	var gate sync.Mutex
	handler := http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("Connection", "close")
		fail := func(n int, msg string) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(n)
			json.NewEncoder(w).Encode(map[string]string{"error": msg})
		}
		if q.Host != addr {
			fail(403, "invalid host")
			return
		}
		if q.URL.Path == "/" && q.Method == "GET" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write(html)
			return
		}
		if subtle.ConstantTimeCompare([]byte(q.Header.Get("X-Diagnostic-Token")), []byte(token)) != 1 {
			fail(403, "invalid token")
			return
		}
		if !gate.TryLock() {
			fail(429, "busy")
			return
		}
		defer gate.Unlock()
		w.Header().Set("Content-Type", "application/json; charset=utf-8")

		if q.URL.Path == "/api/config" && q.Method == "GET" {
			r.mu.Lock()
			c := r.cfg
			r.mu.Unlock()
			json.NewEncoder(w).Encode(map[string]any{
				"host":      c.host,
				"port":      c.port,
				"user":      c.user,
				"connected": c.host != "" && c.user != "",
			})
			return
		}

		if q.URL.Path == "/api/connect" && q.Method == "POST" {
			var req struct {
				Host         string `json:"host"`
				Port         int    `json:"port"`
				User         string `json:"user"`
				Password     string `json:"password"`
				Sudo         bool   `json:"sudo"`
				TrustHostKey bool   `json:"trust_hostkey"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, q.Body, 4096)).Decode(&req); err != nil {
				fail(400, "잘못된 요청 형식")
				return
			}
			if req.Port == 0 {
				req.Port = 22
			}
			if err := validTarget(req.Host, req.User, req.Port); err != nil {
				fail(400, err.Error())
				return
			}
			cfg := sshConfig{
				host:     net.ParseIP(strings.TrimSpace(req.Host)).To4().String(),
				port:     req.Port,
				user:     strings.TrimSpace(req.User),
				password: req.Password,
				sudo:     req.Sudo,
			}
			if err := r.testConnect(cfg, req.TrustHostKey); err != nil {
				var hk *hostKeyPromptError
				if errors.As(err, &hk) {
					w.WriteHeader(409)
					json.NewEncoder(w).Encode(map[string]any{
						"need_trust":  true,
						"fingerprint": hk.fingerprint,
						"key_type":    hk.keyType,
					})
					return
				}
				fail(502, "SSH 연결 실패: "+err.Error())
				return
			}
			json.NewEncoder(w).Encode(map[string]any{
				"ok":   true,
				"host": cfg.host,
				"port": cfg.port,
				"user": cfg.user,
			})
			return
		}

		if q.URL.Path == "/api/disconnect" && q.Method == "POST" {
			r.disconnect()
			json.NewEncoder(w).Encode(map[string]bool{"ok": true})
			return
		}

		if q.URL.Path == "/api/export" && q.Method == "POST" {
			b, e := io.ReadAll(http.MaxBytesReader(w, q.Body, maxJSON))
			if e != nil || !json.Valid(b) {
				fail(400, "JSON 오류 또는 크기 초과")
				return
			}
			p, e := saveFile(root, "robot", "json", b)
			if e != nil {
				fail(400, e.Error())
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"path": p})
			return
		}

		if q.URL.Path == "/api/export-sysinfo" && q.Method == "POST" {
			var req struct {
				Raw    string `json:"raw"`
				Source string `json:"source"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, q.Body, maxJSON)).Decode(&req); err != nil || req.Raw == "" {
				fail(400, "sysinfo 데이터 없음")
				return
			}
			p, e := saveFile(root, "sysinfo", "html", renderSysinfoHTML(req.Raw, req.Source))
			if e != nil {
				fail(400, e.Error())
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"path": p})
			return
		}

		if q.URL.Path == "/api/sysinfo" && q.Method == "GET" {
			raw, err := r.runSysinfo()
			if err != nil {
				fail(502, err.Error())
				return
			}
			json.NewEncoder(w).Encode(map[string]any{
				"raw":       raw,
				"timestamp": time.Now().Format("2006-01-02 15:04:05"),
			})
			return
		}

		action := strings.TrimPrefix(q.URL.Path, "/api/")
		if q.Method != "GET" || !strings.HasPrefix(q.URL.Path, "/api/") || !strings.Contains("|snapshot|logs|identify|traffic|lidar-info|measure-start|sample|measure-end|", "|"+action+"|") {
			fail(404, "not found")
			return
		}
		b, e := r.query(action)
		if e != nil {
			fail(502, e.Error())
			return
		}
		w.Write(b)
	})

	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 125 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8192}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	var bcmd *exec.Cmd
	if !*noBrowser {
		bcmd, e = launchBrowser(root, url, *browser)
		if e != nil {
			fmt.Fprintln(os.Stderr, "브라우저 자동 실행 실패:", e, "\n위 웹 UI 주소를 직접 복사해 브라우저에서 여세요.")
		} else {
			go bcmd.Wait()
		}
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)
	select {
	case <-sig:
	case e = <-done:
		if e != http.ErrServerClosed {
			return e
		}
	}
	server.Close()
	r.stop()
	if bcmd != nil {
		fmt.Println("종료 전 전용 브라우저 창도 닫으세요.")
	}
	return nil
}
