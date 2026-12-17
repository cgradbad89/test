"""One disposable Linux job. No browser-supplied paths, PIDs or shell commands."""
import sys,os,ctypes,hashlib,signal,select,time,subprocess,socket
from pathlib import Path as P
def need(ok):
    if not ok:raise RuntimeError('stop')
def read(p):return P(p).read_text().strip()
def cmd(*args,data=None):
    return subprocess.run(args,input=data,text=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True,timeout=3).stdout
def ns(pid,name):return os.readlink('/proc/%s/ns/%s'%(pid,name))
def status(p):
    return dict(line.split(':',1) for line in (p/'status').read_text().splitlines())
def procs():
    return set(map(int,read(group/'cgroup.procs').split()))
def policy_ids():
    # Query only this fresh service's two direct systemd cgroup IP filters.
    # BPF_PROG_QUERY (16) never attaches or loads a program. Reject unsupported
    # kernels, missing filters, multiple direct attachments or later change.
    import struct
    fd=os.open(group,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        result=[]
        for direction in (0,1): # BPF_CGROUP_INET_INGRESS, BPF_CGROUP_INET_EGRESS
            ids=(ctypes.c_uint32*2)()
            attr=ctypes.create_string_buffer(32)
            struct.pack_into('=IIIIQI',attr,0,fd,direction,0,0,ctypes.addressof(ids),2)
            need(ctypes.CDLL(None).syscall(321,16,ctypes.byref(attr),32)==0)
            need(struct.unpack_from('=I',attr,24)[0]==1 and ids[0]>0)
            result.append(ids[0])
        return tuple(result)
    finally:os.close(fd)
def checknet():
    need(policy_ids()==policies)
    need(read('/proc/sys/kernel/unprivileged_bpf_disabled') in ('1','2'))
    need(ns('self','net')==local and ns(1,'net')!=local)
    need([p.name for p in P('/sys/class/net').iterdir()]==['lo'])
    need(len(read('/proc/net/route').splitlines())==1)
    need(cmd('iptables','-S')==rules)
    need(read('/proc/sys/kernel/apparmor_restrict_unprivileged_userns')=='1')
# Build in a private mount namespace before either workload exists. Project
# only individual regular files from fixed roots, never a host directory.
import re,stat
jail=P('/tmp/closed-root')
def mount(src,dest,fstype=None,flags=0,opts=None):
    def b(x):return None if x is None else os.fsencode(x)
    need(ctypes.CDLL(None).mount(b(src),b(dest),b(fstype),flags,b(opts))==0)
def new_mounts():
    before=ns('self','mnt')
    os.unshare(os.CLONE_NEWNS)
    need(ns('self','mnt')!=before)
    mount(None,'/',flags=(1<<14)|(1<<18)) # recursive, private
# The stock browser and its package database never supply any executable.
# Revalidate the image from the signed archive on both sides of the run.
BIN=P.cwd()/'image/chrome'
EXEC='/opt/google/chrome/chrome'
FILES={
    'chrome':(311565640, '67a36160675313c0a36d1996f20f64702c9177162f926f6ae1811c3307d2d1fb'),
    'chrome_crashpad_handler':(2039704, '0c7356a882eaa7662c93912e1d102c414635a261ef8bff08247a6bef23644e11'),
    'chrome_100_percent.pak':(968676, '4b670b265a577d8a383fd2d7b8af028cf348215a7ea32101918ea07a563acc51'),
    'chrome_200_percent.pak':(1569832, '387a7a03aef3c14a3ec6811ead08ddb907251f597824d2196d53334258e31a7d'),
    'icudtl.dat':(10686384, 'eccdb4c815b98d90dba72c85f156ca3ced5a2625923655f50d8702217951d15c'),
    'resources.pak':(27091201, 'eec703224cb77d970a5d69f86d6ae3de9c484cb894aa7aca81b657aeed590798'),
    'locales/en-US.pak':(595932, '8f627ed941b41ba35a09348e5c9aa3b3cde117fd5dba7bd7a6651e6fabc53db0'),
    'v8_context_snapshot.bin':(714024, 'e14ddd874ac90b2d33fbddf96152099152b9a29e85971db0dbe641c4863bcc61'),
    'libvk_swiftshader.so':(4582696, '8fb53782c6c8438f4a7b26c95da6834eda73def5865aa25adf178ecd70de41a8'),
    'libvulkan.so.1':(618808, '149b250b122d497c33cf314c8e9fba1f66fb5e42cc930a79be214425b0184af0'),
}
def identity(st):
    need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and not st.st_mode&0o022)
    return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
def digest_exe(path,live=False):
    flags=os.O_RDONLY|os.O_CLOEXEC|(0 if live else os.O_NOFOLLOW)
    before=identity(path.stat())
    with os.fdopen(os.open(path,flags),'rb') as f:
        need(identity(os.fstat(f.fileno()))==before and 0<before[2]<=512*1024*1024)
        h=hashlib.file_digest(f,'sha256').hexdigest()
        need(identity(os.fstat(f.fileno()))==before==identity(path.stat()))
    return before,h
def inventory(final=False):
    def check(label):
        stage('chrome-package-final' if final else label)
    check('chrome-package-inventory')
    image=BIN.parent
    need(image.resolve(strict=True)==image and (image/'locales').resolve(strict=True)==image/'locales')
    need({p.name for p in image.iterdir()}=={n.split('/')[0] for n in FILES})
    need({p.name for p in (image/'locales').iterdir()}=={'en-US.pak'})
    selected={}
    for label,(size,pin) in FILES.items():
        p=image/label
        check('chrome-package-permission')
        need(p.resolve(strict=True)==p and all(q.stat().st_uid==0 and not q.stat().st_mode&0o022 for q in p.parents))
        expected=0o555 if label in ('chrome','chrome_crashpad_handler') else 0o444
        need(stat.S_IMODE(p.stat().st_mode)==expected)
        check('chrome-package-verify')
        seal,digest=digest_exe(p)
        need(seal[2]==size and digest==pin)
        selected[p]=seal
    return selected
def verify_binary(live,final=False):
    stage('chrome-executable-final' if final else 'chrome-executable-live' if live else 'chrome-executable-projection')
    target=jail/EXEC[1:]
    need(BIN.resolve(strict=True)==BIN and target.resolve(strict=True)==target)
    need(identity(BIN.lstat())==identity(target.lstat())==baseline[0])
    if live:
        exe=P('/proc',str(browser),'exe')
        need(exe.samefile(target) and digest_exe(exe,True)==baseline)
    else:
        need(digest_exe(target)==baseline)
def prepare():
    new_mounts()
    jail.mkdir(mode=0o700)
    mount('tmpfs',jail,'tmpfs',6,'mode=0755,size=64M')
    for name in ('etc/fonts','usr/share/fonts','opt/google/chrome','opt/check','lib/x86_64-linux-gnu',
                 'lib64','dev/shm','proc','tmp','old'):
        (jail/name).mkdir(parents=True,exist_ok=True)
    files=set()
    def file(src,label,device=False):
        src=P(src).resolve(strict=True)
        need(label.startswith('/') and '..' not in P(label).parts)
        dest=jail/label[1:]
        if dest in files:return
        st=src.stat()
        need(stat.S_ISCHR(st.st_mode) if device else
             stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022)
        dest.parent.mkdir(parents=True,exist_ok=True);dest.touch(exist_ok=False)
        mount(src,dest,flags=4096)
        mount(None,dest,flags=4096|32|2|(8 if device else 1|4))
        need(dest.samefile(src))
        files.add(dest)
    for n in ('null','zero','full','urandom','random'):
        file('/dev/'+n,'/dev/'+n,True)
    for name in ('index.html','runs.js','driver.mjs','relay.mjs','observe.mjs','pins.json','node'):
        file(name,'/opt/check/'+name)
    chrome_dir=BIN.parent
    queue=[P('node').resolve()]
    stage('chrome-executable-projection')
    for p,seal in selected.items():
        need(p.resolve(strict=True)==p and identity(p.lstat())==seal)
        label=p.relative_to(chrome_dir)
        file(p,'/opt/google/chrome/'+str(label))
        need(identity((jail/'opt/google/chrome'/label).stat())==seal)
        if p.name in ('chrome','chrome_crashpad_handler') or '.so' in p.name:queue.append(p)
    stage('sandbox')
    arch=P('/usr/lib/x86_64-linux-gnu')
    loader=arch/'ld-linux-x86-64.so.2'
    file(loader,'/lib64/'+loader.name)
    seen=set()
    while queue:
        p=queue.pop()
        if p in seen:continue
        seen.add(p);need(len(seen)<384)
        # Inspect dynamic tags as data. Do not run a binary to discover libraries.
        tags=cmd('/usr/bin/readelf','-dW',str(p))
        for line0 in tags.splitlines():
            if '(NEEDED)' not in line0:continue
            match=re.search(r'\[([A-Za-z0-9_.+-]+)\]$',line0);need(match)
            so=match[1]
            if (chrome_dir/so) in selected:
                need((jail/'opt/google/chrome'/so) in files);continue
            origin=(arch/so).resolve(strict=True)
            need(origin.is_relative_to(arch))
            file(origin,'/lib/x86_64-linux-gnu/'+so);queue.append(origin)
    for f in ['DejaVuSans.ttf','DejaVuSans-Bold.ttf']:
        file('/usr/share/fonts/truetype/dejavu/'+f,'/usr/share/fonts/'+f)
    file('/usr/share/zoneinfo/America/New_York','/usr/share/zoneinfo/America/New_York')
    (jail/'etc/fonts/fonts.conf').write_text('<fontconfig><dir>/usr/share/fonts</dir><cachedir prefix="xdg">fontconfig</cachedir></fontconfig>')
    (jail/'etc/passwd').write_text('browser:x:26001:26001::/tmp/h26001:/bin/false\nfixture:x:26002:26002::/tmp/h26002:/bin/false\n')
    (jail/'etc/hosts').write_text('127.0.0.1 localhost\n')
    (jail/'etc/nsswitch.conf').write_text('hosts: files\npasswd: files\n')
    mount('tmpfs',jail/'tmp','tmpfs',14,'mode=1777,size=512M')
    mount('tmpfs',jail/'dev/shm','tmpfs',14,'mode=1777,size=256M')
    for uid in (26001,26002):
        d=jail/'tmp'/('h'+str(uid));d.mkdir(mode=0o700);os.chown(d,uid,uid)
    mount('proc',jail/'proc','proc',15,'hidepid=2')
    mount(None,jail,flags=4096|32|1|2|4)
    # Reject any mount outside the projected files and fresh pseudo-filesystems.
    targets={P(row.split()[4]) for row in read('/proc/self/mountinfo').splitlines()}
    need({p for p in targets if p.is_relative_to(jail)}==files|{jail,jail/'proc',jail/'tmp',jail/'dev/shm'})
def enter_root():
    new_mounts()
    os.chdir(jail)
    libc=ctypes.CDLL(None)
    # x86-64 pivot_root. No open directory FD is retained across this boundary.
    need(libc.syscall(155,b'.',b'old')==0)
    os.chdir('/')
    need(libc.umount2(b'/old',2)==0)
    need(os.statvfs('/').f_flag&os.ST_RDONLY)
    need(not P('/run').exists() and not P('/var').exists() and not list(P('/old').iterdir()))
    os.chdir('/opt/check')
def nested_net(p):
    # A separate network namespace does not inherit the relay firewall. Require
    # an empty IP stack, never grant it the parent's loopback exception.
    net=p/'net'
    def rows(name):return read(net/name).splitlines()
    need([l.split(':')[0].strip() for l in rows('dev')[2:]]==['lo'])
    need(len(rows('route'))==1 and not rows('if_inet6'))
    # No prefix or policy-table entry, including local IPv4 assignments.
    fib=[s.strip() for s in rows('fib_trie')]
    need('Main:' in fib and 'Local:' in fib and all(s in ('Main:','Local:','+-- 0.0.0.0/0 0 0 0') for s in fib))
    # Only IPv6 unreachable default sentinels on lo. No address or gateway.
    for row in rows('ipv6_route'):
        f=row.split()
        need(len(f)==10 and f[:5]==['0'*32,'00','0'*32,'00','0'*32] and f[9]=='lo' and int(f[8],16)&0x200)
    for name in ('tcp','tcp6','udp','udp6','raw','raw6','packet'):
        need(len(rows(name))==1)

def isolated_child(uid,argv,links):
    # Only intended anonymous pipes and /dev/null survive exec.
    pid=os.fork()
    if pid:return pid
    try:
        import fcntl
        copies=[fcntl.fcntl(fd,fcntl.F_DUPFD_CLOEXEC,40) for fd in links]
        fd=os.open('/dev/null',os.O_RDWR)
        for j in range(3):os.dup2(fd,j)
        for j,src in enumerate(copies,3):os.dup2(src,j)
        os.closerange(3+len(copies),1048576)
        need(all(stat.S_ISFIFO(os.fstat(i).st_mode) for i in range(3,3+len(copies))))
        enter_root()
        libc=ctypes.CDLL(None)
        for cap in range(int(read('/proc/sys/kernel/cap_last_cap'))+1):need(libc.prctl(24,cap,0,0,0)==0)
        os.setgroups([]);os.setresgid(uid,uid,uid);os.setresuid(uid,uid,uid)
        need(libc.prctl(38,1,0,0,0)==0)
        need(not P('/proc/1').exists() and not P('/proc',str(os.getppid())).exists())
        need(all(int(p.name)==os.getpid() for p in P('/proc').glob('[0-9]*')))
        home='/tmp/h'+str(uid)
        os.execve(argv[0],argv,dict(HOME=home,TMPDIR=home,LANG='C.UTF-8',TZ='America/New_York',PATH='/usr/bin:/bin'))
    finally:os._exit(1)
def stage(code):
    global phase
    phase=code
def witness():
    stage('network')
    checknet()
    stage('sandbox')
    ps=procs()
    need({os.getpid(),browser,observer}<=ps and len(ps)<=80)
    need(ns(browser,'net')==ns(observer,'net')==local and ns(browser,'user')==ns('self','user'))
    stage('chrome-executable-live')
    need(identity(P('/proc',str(browser),'exe').stat())==baseline[0])
    stage('sandbox')
    need(P('/proc',str(observer),'exe').samefile('node'))
    need(read(P('/proc',str(browser),'attr/current')).split(' (')[0] in ('chrome','/opt/google/chrome/chrome'))
    need(ns(observer,'user')==ns('self','user'))
    ns0=ns(browser,'pid'); render=0
    for pid in ps-{os.getpid()}:
        p=P('/proc',str(pid))
        s=status(p);uid=26002 if pid==observer else 26001
        need(all(list(map(int,s[k].split()))==[uid]*4 for k in ('Uid','Gid')))
        need(int(s['NoNewPrivs'])==1 and not s['Groups'].strip())
        args=(p/'cmdline').read_bytes().split(b'\0')
        need(not any(a.split(b'=')[0] in forbidden for a in args))
        need(ns(pid,'mnt')==ns(observer if pid==observer else browser,'mnt')!=ns('self','mnt'))
        if pid in (browser,observer):need((p/'root').samefile(jail))
        stage('network')
        netns=ns(pid,'net')
        if netns!=local:
            need(ns(pid,'user')!=ns('self','user'))
            nested_net(p)
        for task in (p/'task').iterdir():
            tid=int(task.name)
            need(ns(tid,'net')==netns and ns(tid,'mnt')==ns(pid,'mnt'))
            info=status(task)
            # No task may administer links, routes or raw IP in a sampled namespace.
            need(not any(int(info[k],16)&((1<<12)|(1<<13)) for k in ('CapEff','CapPrm','CapInh','CapAmb')))
        need(ns(pid,'net')==netns)
        stage('sandbox')
        if ns(pid,'user')==ns('self','user'):
            need(all(int(s[k],16)==0 for k in ('CapEff','CapPrm','CapAmb','CapBnd','CapInh')))
        if b'--type=renderer' in args:
            need((p/'exe').samefile(BIN) and ns(pid,'user')!=ns(browser,'user') and ns(pid,'pid')!=ns0 and ns(pid,'net')!=local)
            need(all(list(map(int,read(p/f).split()))==[uid,uid,1] for f in ('uid_map','gid_map')))
            for task in (p/'task').iterdir():
                info=status(task)
                need(int(info['Seccomp'])==2 and int(info['Seccomp_filters'])>int(status(P('/proc',str(browser)))['Seccomp_filters']))
                need(int(info['NoNewPrivs'])==1 and all(int(info[k],16)==0 for k in ('CapEff','CapPrm','CapAmb','CapInh')))
            render+=1
    need(render>0)
    # Cross-check the live set before authorizing any data.
    need(procs()==ps)
    stage("network")
    listening=[l.split()[1] for f in ['tcp','tcp6'] for l in read('/proc/net/'+f).splitlines()[1:] if l.split()[3]=='0A']
    need(listening==['0100007F:%04X'%19665])
def line():
    data=b'';deadline=time.monotonic()+3.5
    while True:
        need(select.select([r],[],[],max(0,deadline-time.monotonic()))[0])
        x=os.read(r,1);need(x and len(data)<32)
        if x==b'\n':return data.decode('ascii')
        data+=x
def check(canary):
    # Child with workload UID proves positive path and denied listening trap.
    child=os.fork()
    if not child:
        try:
            for s in canary:s.close()
            os.setgroups([]);os.setgid(26001);os.setuid(26001)
            for port,ok in [(19665,True),(19666,False)]:
                with socket.socket() as s:
                    s.settimeout(.4)
                    try:s.connect(('127.0.0.1',port));success=True
                    except TimeoutError:success=False
                    need(ok==success)
            os._exit(0)
        finally:os._exit(2)
    need(os.waitpid(child,0)[1]==0)
    for s in canary:s.close()
def run():
    global local,rules,group,policies,chrome,forbidden,browser,observer,r,baseline,selected
    signal.alarm(90)
    need(sys.version_info>=(3,12) and hasattr(os,'unshare') and hasattr(os,'CLONE_NEWNS'))
    need(os.geteuid()==0 and os.uname().machine=='x86_64' and ns(1,'net')!=ns('self','net'))
    need(read('/proc/self/cgroup').startswith('0::/system.slice/runs-'))
    group=P('/sys/fs/cgroup'+read('/proc/self/cgroup')[3:])
    need(procs()=={os.getpid()})
    stage('network')
    policies=policy_ids()
    local=ns('self','net')
    need([p.name for p in P('/sys/class/net').iterdir()]==['lo'])
    need(not read('/proc/net/unix').splitlines()[1:])
    for f in ('tcp','tcp6','udp','udp6'):
        need(not read('/proc/net/'+f).splitlines()[1:])
    need(not any(row.split(':')[2] in ('26001','26002') for row in read('/etc/passwd').splitlines()))
    stage('runner')
    chrome=EXEC
    selected=inventory()
    stage('chrome-executable-baseline')
    baseline=digest_exe(BIN)
    need(selected[BIN]==baseline[0] and baseline[1]==FILES['chrome'][1])
    stage('runner')
    need(os.path.exists('/sys/module/apparmor') and read('/sys/module/apparmor/parameters/enabled')=='Y')
    stage("network")
    # Firewall in the already isolated service namespace only.
    cmd('iptables-restore',data="""*filter
:INPUT DROP [0:0]
:OUTPUT DROP [0:0]
:FORWARD DROP [0:0]
-A INPUT -i lo -s 127.0.0.1 -d 127.0.0.1 -p tcp --dport 19665 -j ACCEPT
-A INPUT -i lo -s 127.0.0.1 -d 127.0.0.1 -p tcp --sport 19665 -m conntrack --ctstate ESTABLISHED -j ACCEPT
-A OUTPUT -o lo -s 127.0.0.1 -d 127.0.0.1 -p tcp --dport 19665 -m owner --uid-owner 26001 -j ACCEPT
-A OUTPUT -o lo -s 127.0.0.1 -d 127.0.0.1 -p tcp --sport 19665 -m owner --uid-owner 26002 -m conntrack --ctstate ESTABLISHED -j ACCEPT
COMMIT
""")
    rules=cmd('iptables','-S')
    need(all(('-P '+k+' DROP') in rules for k in ['INPUT','OUTPUT','FORWARD']) and len(rules.splitlines())==7)
    checknet()
    for family in (socket.AF_INET6,socket.AF_VSOCK):
        try:socket.socket(family,socket.SOCK_STREAM)
        except OSError as e:need(e.errno in (1,97))
        else:raise ValueError()
    # UID is attached to each listening socket at its creation.
    traps=[]
    os.seteuid(26002)
    for port in (19665,19666):
        s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        s.bind(('127.0.0.1',port));s.listen(1);traps.append(s)
    os.seteuid(0);check(traps)
    stage('sandbox')
    prepare()
    verify_binary(False)
    stage("sandbox")
    forbidden=set(b'--no-sandbox --disable-setuid-sandbox --disable-namespace-sandbox --disable-seccomp-filter-sandbox --disable-gpu-sandbox --single-process --remote-debugging-port'.split())
    a,b=os.pipe();c,d=os.pipe();r,w=os.pipe();x,y=os.pipe()
    browser=isolated_child(26001,[chrome,'--headless=new','--remote-debugging-pipe','--no-first-run','--no-default-browser-check',
        '--disable-background-networking','--disable-component-update','--disable-sync','--disable-quic','--disable-breakpad',
        '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1','--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
        '--user-data-dir=/tmp/h26001/profile','about:blank'],[a,d])
    observer=isolated_child(26002,['./node','observe.mjs'],[b,c,w,x])
    for f in (a,b,c,d,w,x):os.close(f)
    sequence=['sealed:0']
    n=0
    for i,count in enumerate((5,3,2,3,3)):
        for _ in range(count):sequence.append('request:'+str(n));n+=1
        sequence.append('sample:'+str(i))
    sequence.append('finish:3')
    for step in sequence:
        need(line()==step)
        witness()
        if step in ('sealed:0','finish:3'):verify_binary(True)
        stage('browser')
        os.write(y,b'ok\n')
    need(line()=='done' and os.waitpid(observer,0)[1]==0 and os.read(r,1)==b'')
    stage('cleanup')
    os.kill(browser,signal.SIGTERM)
    os.waitpid(browser,0)
    for _ in range(50):
        if procs()=={os.getpid()}:break
        time.sleep(.05)
    need(procs()=={os.getpid()})
    checknet()
    verify_binary(False,final=True)
    need(inventory(final=True)==selected)
    stage('chrome-executable-final')
    need(digest_exe(BIN)==baseline)
    print(baseline[1])
    print('PASS sandbox loopback controls=23 loaders=4 reloads=3 reads=6 command=1 mirror=hidden withdrawal=hidden drained=1')
if __name__=='__main__':
    stage('runner')
    try:run()
    except BaseException:
        print(phase,flush=True)
        sys.exit(1)
