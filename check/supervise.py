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
jail=P.cwd()/'closed'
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
LIBS=('ld-linux-x86-64.so.2', 'libGLdispatch.so.0', 'libX11.so.6', 'libXau.so.6', 'libXcomposite.so.1', 'libXcursor.so.1', 'libXdamage.so.1', 'libXdmcp.so.6', 'libXext.so.6', 'libXfixes.so.3', 'libXft.so.2', 'libXi.so.6', 'libXinerama.so.1', 'libXrandr.so.2', 'libXrender.so.1', 'libasound.so.2', 'libatk-1.0.so.0', 'libatk-bridge-2.0.so.0', 'libatspi.so.0', 'libavahi-client.so.3', 'libavahi-common.so.3', 'libblkid.so.1', 'libbrotlicommon.so.1', 'libbrotlidec.so.1', 'libbsd.so.0', 'libbz2.so.1.0', 'libc.so.6', 'libcairo.so.2', 'libcap.so.2', 'libcom_err.so.2', 'libcrypto.so.3', 'libcups.so.2', 'libdatrie.so.1', 'libdbus-1.so.3', 'libdl.so.2', 'libdrm.so.2', 'libdrm_amdgpu.so.1', 'libdrm_intel.so.1', 'libelf.so.1', 'libexpat.so.1', 'libffi.so.8', 'libfontconfig.so.1', 'libfreetype.so.6', 'libfribidi.so.0', 'libgbm.so.1', 'libgcc_s.so.1', 'libgcrypt.so.20', 'libgio-2.0.so.0', 'libglib-2.0.so.0', 'libgmodule-2.0.so.0', 'libgmp.so.10', 'libgnutls.so.30', 'libgobject-2.0.so.0', 'libgpg-error.so.0', 'libgraphite2.so.3', 'libgssapi_krb5.so.2', 'libharfbuzz.so.0', 'libhogweed.so.6', 'libidn2.so.0', 'libk5crypto.so.3', 'libkeyutils.so.1', 'libkrb5.so.3', 'libkrb5support.so.0', 'liblz4.so.1', 'liblzma.so.5', 'libm.so.6', 'libmd.so.0', 'libmount.so.1', 'libnettle.so.8', 'libnspr4.so', 'libnss3.so', 'libnssutil3.so', 'libp11-kit.so.0', 'libpango-1.0.so.0', 'libpciaccess.so.0', 'libpcre2-8.so.0', 'libpixman-1.so.0', 'libplc4.so', 'libplds4.so', 'libpng16.so.16', 'libpthread.so.0', 'libresolv.so.2', 'librt.so.1', 'libselinux.so.1', 'libsmime3.so', 'libsqlite3.so.0', 'libssl.so.3', 'libstdc++.so.6', 'libsystemd.so.0', 'libtasn1.so.6', 'libthai.so.0', 'libudev.so.1', 'libunistring.so.5', 'libuuid.so.1', 'libwayland-server.so.0', 'libxcb-dri2.so.0', 'libxcb-dri3.so.0', 'libxcb-present.so.0', 'libxcb-randr.so.0', 'libxcb-render.so.0', 'libxcb-shm.so.0', 'libxcb-sync.so.1', 'libxcb-xfixes.so.0', 'libxcb.so.1', 'libxkbcommon.so.0', 'libxshmfence.so.1', 'libz.so.1', 'libzstd.so.1', 'libsoftokn3.so', 'libfreeblpriv3.so', 'libsoftokn3.chk', 'libfreeblpriv3.chk')
SUPPORT={'DejaVuSans-Bold.ttf': (708920, '5c1247acef7f2b8522a31742c76d6adcb5569bacc0be7ceaa4dc39dd252ce895'), 'DejaVuSans.ttf': (759720, 'ae7b7855e115a5966d8b1b3f80f254ccc117ec86f9965e202ee2940453837280'), 'New_York': (3552, 'e9ed07d7bee0c76a9d442d091ef1f01668fee7c4f26014c0a868b19fe6c18a95'), 'node': (124721368, '72e21d4997cdf1d1b4046a02d2d8556a5efae6d1d734d077674bc6b1e83a117e'), 'driver.mjs': (5747, 'da1669f54271c0a7ef3010407a334b552d6ba63b0b09b09f2664dfb3ef9ca51a'), 'relay.mjs': (3727, 'b14681995edcc4cecb346e51a2b0fc68dd66ed5ba07cd1d2db961b4871ca468f'), 'observe.mjs': (5649, '764c56ddd77d3602072120c0cf048eef4b47a499dbd9527b11aaab56322be53e'), 'runs.js': (286508, 'c10a8106b85bae5fe53a4cc81d339922d6cfb29cf21c798dea84cc730db90c45'), 'index.html': (194, '7661032ac9ee58badddc954c901f55d8ec1ad6fef2dd9a2ef07bb1a9ccbc033a'), 'pins.json': (152, 'eec4eb28c8e65e9694cc6ae23a86e5ad3d9c5cf6d3e0811f4c6613bef0dfbb0e')}
CATALOG=('/', '@', '@/image', '@/image/locales', '@/closed', '/usr', '/usr/lib', '/usr/lib/x86_64-linux-gnu', '/dev', '/dev/null', '/dev/zero', '/dev/full', '/dev/urandom', '/dev/random', '@/image/chrome', '@/image/chrome_crashpad_handler', '@/image/chrome_100_percent.pak', '@/image/chrome_200_percent.pak', '@/image/icudtl.dat', '@/image/resources.pak', '@/image/locales/en-US.pak', '@/image/v8_context_snapshot.bin', '@/image/libvk_swiftshader.so', '@/image/libvulkan.so.1', '@/DejaVuSans-Bold.ttf', '@/DejaVuSans.ttf', '@/New_York', '@/node', '@/driver.mjs', '@/relay.mjs', '@/observe.mjs', '@/runs.js', '@/index.html', '@/pins.json', 'abi/ld-linux-x86-64.so.2', 'abi/libGLdispatch.so.0', 'abi/libX11.so.6', 'abi/libXau.so.6', 'abi/libXcomposite.so.1', 'abi/libXcursor.so.1', 'abi/libXdamage.so.1', 'abi/libXdmcp.so.6', 'abi/libXext.so.6', 'abi/libXfixes.so.3', 'abi/libXft.so.2', 'abi/libXi.so.6', 'abi/libXinerama.so.1', 'abi/libXrandr.so.2', 'abi/libXrender.so.1', 'abi/libasound.so.2', 'abi/libatk-1.0.so.0', 'abi/libatk-bridge-2.0.so.0', 'abi/libatspi.so.0', 'abi/libavahi-client.so.3', 'abi/libavahi-common.so.3', 'abi/libblkid.so.1', 'abi/libbrotlicommon.so.1', 'abi/libbrotlidec.so.1', 'abi/libbsd.so.0', 'abi/libbz2.so.1.0', 'abi/libc.so.6', 'abi/libcairo.so.2', 'abi/libcap.so.2', 'abi/libcom_err.so.2', 'abi/libcrypto.so.3', 'abi/libcups.so.2', 'abi/libdatrie.so.1', 'abi/libdbus-1.so.3', 'abi/libdl.so.2', 'abi/libdrm.so.2', 'abi/libdrm_amdgpu.so.1', 'abi/libdrm_intel.so.1', 'abi/libelf.so.1', 'abi/libexpat.so.1', 'abi/libffi.so.8', 'abi/libfontconfig.so.1', 'abi/libfreetype.so.6', 'abi/libfribidi.so.0', 'abi/libgbm.so.1', 'abi/libgcc_s.so.1', 'abi/libgcrypt.so.20', 'abi/libgio-2.0.so.0', 'abi/libglib-2.0.so.0', 'abi/libgmodule-2.0.so.0', 'abi/libgmp.so.10', 'abi/libgnutls.so.30', 'abi/libgobject-2.0.so.0', 'abi/libgpg-error.so.0', 'abi/libgraphite2.so.3', 'abi/libgssapi_krb5.so.2', 'abi/libharfbuzz.so.0', 'abi/libhogweed.so.6', 'abi/libidn2.so.0', 'abi/libk5crypto.so.3', 'abi/libkeyutils.so.1', 'abi/libkrb5.so.3', 'abi/libkrb5support.so.0', 'abi/liblz4.so.1', 'abi/liblzma.so.5', 'abi/libm.so.6', 'abi/libmd.so.0', 'abi/libmount.so.1', 'abi/libnettle.so.8', 'abi/libnspr4.so', 'abi/libnss3.so', 'abi/libnssutil3.so', 'abi/libp11-kit.so.0', 'abi/libpango-1.0.so.0', 'abi/libpciaccess.so.0', 'abi/libpcre2-8.so.0', 'abi/libpixman-1.so.0', 'abi/libplc4.so', 'abi/libplds4.so', 'abi/libpng16.so.16', 'abi/libpthread.so.0', 'abi/libresolv.so.2', 'abi/librt.so.1', 'abi/libselinux.so.1', 'abi/libsmime3.so', 'abi/libsqlite3.so.0', 'abi/libssl.so.3', 'abi/libstdc++.so.6', 'abi/libsystemd.so.0', 'abi/libtasn1.so.6', 'abi/libthai.so.0', 'abi/libudev.so.1', 'abi/libunistring.so.5', 'abi/libuuid.so.1', 'abi/libwayland-server.so.0', 'abi/libxcb-dri2.so.0', 'abi/libxcb-dri3.so.0', 'abi/libxcb-present.so.0', 'abi/libxcb-randr.so.0', 'abi/libxcb-render.so.0', 'abi/libxcb-shm.so.0', 'abi/libxcb-sync.so.1', 'abi/libxcb-xfixes.so.0', 'abi/libxcb.so.1', 'abi/libxkbcommon.so.0', 'abi/libxshmfence.so.1', 'abi/libz.so.1', 'abi/libzstd.so.1', '@/supervise.py', '@/incoming', '@/checksums.txt', '@/proof', '@/check', '@/etc/fonts/fonts.conf', '@/etc/passwd', '@/etc/hosts', '@/etc/nsswitch.conf', 'abi/libsoftokn3.so', 'abi/libfreeblpriv3.so', 'abi/libsoftokn3.chk', 'abi/libfreeblpriv3.chk')
REASONS=('stat', 'owner', 'device', 'symlink', 'writable', 'directory', 'traverse', 'regular', 'mode', 'ancestor', 'unstable', 'changed', 'size', 'digest', 'dependency', 'inventory', 'projection', 'elf', 'create', 'copy', 'cleanup', 'config')
# The small set of host inputs is part of the trusted Ubuntu runner OS.
# Never resolve a writable path and then trust the result.
ROOT=P.cwd()
ARCH=P('/usr/lib/x86_64-linux-gnu')
DEV={'null':3,'zero':5,'full':7,'urandom':9,'random':8}
class Rejected(Exception):pass
def reject(key,why):
    # No caller-supplied path, status, output, environment or exception text.
    if key not in CATALOG or why not in REASONS:raise RuntimeError('closed')
    raise Rejected('p%03d-%s'%(CATALOG.index(key),why))
def inspect_entry(key,p,kind,expected=None):
    try:s=p.lstat()
    except OSError:reject(key,'stat')
    if s.st_uid!=0:reject(key,'owner')
    if kind=='device':
        if not stat.S_ISCHR(s.st_mode) or s.st_rdev!=os.makedev(1,expected):reject(key,'device')
        return s
    if stat.S_ISLNK(s.st_mode):reject(key,'symlink')
    if s.st_mode&0o022:reject(key,'writable')
    if kind=='dir':
        if not stat.S_ISDIR(s.st_mode):reject(key,'directory')
        if s.st_mode&0o111!=0o111 and key!='@/closed':reject(key,'traverse')
    else:
        if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1:reject(key,'regular')
        if s.st_mode&0o7000:reject(key,'mode')
    if expected is not None and stat.S_IMODE(s.st_mode)!=expected:reject(key,'mode')
    return s
def pathcheck(key,p,kind='file',expected=None):
    for d in reversed(p.parents):
        name='@/'+str(d.relative_to(ROOT)) if d.is_relative_to(ROOT) and d!=ROOT else '@' if d==ROOT else str(d)
        if name not in CATALOG:reject(key,'ancestor')
        inspect_entry(name,d,'dir')
    return inspect_entry(key,p,kind,expected)
def sealed(key,p,size=None,pin=None,mode=None):
    st=pathcheck(key,p,'file',mode)
    try:seal,h=digest_exe(p)
    except Exception:reject(key,'unstable')
    if seal!=identity(st):reject(key,'changed')
    if size is not None and st.st_size!=size:reject(key,'size')
    if pin is not None and h!=pin:reject(key,'digest')
    return seal,h
def library(name,requester):
    # Only exact DT_NEEDED edges. Permit a packaged relative SONAME link
    # only as the final component in the same protected ABI directory.
    if name not in LIBS:reject(requester,'dependency')
    key='abi/'+name
    pathcheck('/usr/lib/x86_64-linux-gnu',ARCH,'dir')
    p=ARCH/name
    try:
        st=p.lstat()
        if stat.S_ISLNK(st.st_mode):
            if name.endswith('.chk'):reject(key,'symlink')
            if st.st_uid!=0:reject(key,'owner')
            target=os.readlink(p)
            if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9.+_-]{0,126}',target):reject(key,'symlink')
            p=ARCH/target
    except OSError:reject(key,'stat')
    record=sealed(key,p)
    try:mode=p.lstat().st_mode
    except OSError:reject(key,'stat')
    if not mode&0o004 or (name=='ld-linux-x86-64.so.2' and not mode&0o001):reject(key,'mode')
    if name in abi and abi[name]!=(p,record):reject(key,'changed')
    abi[name]=(p,record)
    return p
abi={}
def snapshot():
    pathcheck('@',ROOT,'dir',0o755)
    pathcheck('@/supervise.py',ROOT/'supervise.py','file',0o444)
    for label,(size,pin) in SUPPORT.items():
        sealed('@/'+label,ROOT/label,size,pin,0o555 if label=='node' else 0o444)
    for name,num in DEV.items():
        pathcheck('/dev/'+name,P('/dev',name),'device',num)
    for name in list(abi):library(name,'@')
def inventory(final=False):
    stage('chrome-package-final' if final else 'chrome-package-inventory')
    snapshot()
    image=BIN.parent
    for d,expected in [(image,{n.split('/')[0] for n in FILES}),(image/'locales',{'en-US.pak'})]:
        key='@/'+str(d.relative_to(ROOT))
        pathcheck(key,d,'dir',0o755)
        try:actual={p.name for p in d.iterdir()}
        except OSError:reject(key,'stat')
        if actual!=expected:reject(key,'inventory')
    selected={}
    for label,(size,pin) in FILES.items():
        p=image/label
        mode=0o555 if label in ('chrome','chrome_crashpad_handler') else 0o444
        selected[p]=sealed('@/image/'+label,p,size,pin,mode)[0]
    return selected
def verify_binary(live,final=False):
    if not live:stage('chrome-executable-final' if final else 'chrome-executable-projection')
    target=jail/EXEC[1:]
    need(BIN.resolve(strict=True)==BIN and target.resolve(strict=True)==target)
    need(identity(BIN.lstat())==identity(target.lstat())==baseline[0])
    if live:
        exe=P('/proc',str(browser),'exe')
        need(exe.samefile(target) and digest_exe(exe,True)==baseline)
    else:
        need(digest_exe(target)==baseline)
def prepare():
    stage('mount-namespace')
    new_mounts()
    stage('mount-root')
    pathcheck('@/closed',jail,'dir',0o700)
    if list(jail.iterdir()):reject('@/closed','inventory')
    mount('tmpfs',jail,'tmpfs',6,'mode=0755,size=64M')
    stage('mount-tree')
    for name in ('etc/fonts','usr/share/fonts','opt/google/chrome','opt/check','lib/x86_64-linux-gnu',
                 'lib64','dev/shm','proc','tmp','old'):
        (jail/name).mkdir(parents=True,exist_ok=True)
    files=set()
    def file(src,label,key,device=False):
        src=P(src)
        need(src.is_absolute() and label.startswith('/') and '..' not in P(label).parts)
        dest=jail/label[1:]
        if dest in files:
            if not dest.samefile(src):reject(key,'changed')
            return
        if device:pathcheck(key,src,'device',DEV[src.name])
        else:pathcheck(key,src)
        try:
            dest.parent.mkdir(parents=True,exist_ok=True);dest.touch(exist_ok=False)
            mount(src,dest,flags=4096)
            mount(None,dest,flags=4096|32|2|(8 if device else 1|4))
            need(dest.samefile(src))
            if not device:need(os.statvfs(dest).f_flag&os.ST_RDONLY)
        except Exception:reject(key,'projection')
        files.add(dest)
    stage('mount-devices')
    for n in DEV:
        f='/dev/'+n
        file(f,f,f,True)
    stage('mount-code')
    for name in ('driver.mjs','relay.mjs','observe.mjs','node'):
        file(ROOT/name,'/opt/check/'+name,'@/'+name)
    chrome_dir=BIN.parent
    queue=[(ROOT/'node','@/node')]
    stage('chrome-executable-projection')
    for p,seal in selected.items():
        label=str(p.relative_to(chrome_dir))
        key='@/image/'+label
        file(p,'/opt/google/chrome/'+label,key)
        if identity((jail/'opt/google/chrome'/label).stat())!=seal:reject(key,'changed')
        if p.name in ('chrome','chrome_crashpad_handler') or '.so' in p.name:queue.append((p,key))
    stage('mount-loader')
    loader='ld-linux-x86-64.so.2'
    file(library(loader,'@/node'),'/lib64/'+loader,'abi/'+loader)
    stage('mount-nss')
    # NSS loads the internal software token with dlopen. Noble's token
    # uses freeblpriv directly. Only project these two modules and their
    # paired integrity files, through the same protected ABI source path.
    for owner,soname in (('libnss3.so','libsoftokn3.so'),('libsoftokn3.so','libfreeblpriv3.so')):
        origin=library(owner,'@/image/chrome')
        if soname.encode()+b'\0' not in origin.read_bytes():reject('abi/'+owner,'dependency')
        module=library(soname,'abi/'+owner)
        companion=soname[:-3]+'.chk'
        checkfile=library(companion,'abi/'+soname)
        if checkfile.stat().st_size!=84:reject('abi/'+companion,'size')
        for member,src in [(soname,module),(companion,checkfile)]:
            file(src,'/lib/x86_64-linux-gnu/'+member,'abi/'+member)
        queue.append((module,'abi/'+soname))
    stage('mount-elf')
    seen=set()
    while queue:
        p,key=queue.pop()
        if p in seen:continue
        seen.add(p);need(len(seen)<=len(LIBS)+5)
        try:tags=cmd('/usr/bin/readelf','-hW','-lW','-dW',str(p))
        except Exception:reject(key,'elf')
        if not (re.search(r'Class:\s+ELF64',tags) and re.search(r'Machine:\s+Advanced Micro Devices X86-64',tags)):
            reject(key,'elf')
        interp=re.findall(r'Requesting program interpreter: ([^\]]+)\]',tags)
        if interp and interp!=['/lib64/ld-linux-x86-64.so.2']:reject(key,'elf')
        if p in (BIN,ROOT/'node',BIN.parent/'chrome_crashpad_handler') and not interp:reject(key,'elf')
        for line0 in tags.splitlines():
            if '(NEEDED)' not in line0:continue
            match=re.search(r'\[([A-Za-z0-9_.+-]+)\]$',line0)
            if not match:reject(key,'dependency')
            so=match[1]
            if so.endswith('.chk'):reject(key,'dependency')
            if (chrome_dir/so) in selected:
                need((jail/'opt/google/chrome'/so) in files);continue
            origin=library(so,key)
            file(origin,'/lib/x86_64-linux-gnu/'+so,'abi/'+so)
            queue.append((origin,'abi/'+so))
    for soname in ('libnss3.so','libsoftokn3.so','libfreeblpriv3.so','libsqlite3.so.0'):
        if soname not in abi or abi[soname][0] not in seen:reject('abi/'+soname,'dependency')
    stage('mount-data')
    for f in ['DejaVuSans.ttf','DejaVuSans-Bold.ttf']:
        file(ROOT/f,'/usr/share/fonts/'+f,'@/'+f)
    file(ROOT/'New_York','/usr/share/zoneinfo/America/New_York','@/New_York')
    snapshot()
    def config(name,data):
        key='@/'+name
        try:
            f=jail/name
            with f.open('x') as stream:stream.write(data)
            f.chmod(0o444)
            need(f.read_text()==data and f.stat().st_uid==0 and stat.S_IMODE(f.stat().st_mode)==0o444)
        except Exception:reject(key,'config')
    config('etc/fonts/fonts.conf','<fontconfig><dir>/usr/share/fonts</dir><cachedir prefix="xdg">fontconfig</cachedir></fontconfig>')
    config('etc/passwd','browser:x:26001:26001::/tmp/h26001:/bin/false\nfixture:x:26002:26002::/tmp/h26002:/bin/false\n')
    config('etc/hosts','127.0.0.1 localhost\n')
    config('etc/nsswitch.conf','hosts: files\npasswd: files\n')
    stage('mount-tmp')
    mount('tmpfs',jail/'tmp','tmpfs',14,'mode=1777,size=512M')
    stage('mount-shm')
    mount('tmpfs',jail/'dev/shm','tmpfs',14,'mode=1777,size=256M')
    for uid in (26001,26002):
        d=jail/'tmp'/('h'+str(uid));d.mkdir(mode=0o700);os.chown(d,uid,uid)
    stage('mount-proc')
    mount('proc',jail/'proc','proc',15,'hidepid=2')
    stage('mount-seal')
    mount(None,jail,flags=4096|32|1|2|4)
    # Reject any mount outside the projected files and fresh pseudo-filesystems.
    stage('mount-inventory')
    targets={P(row.split()[4]) for row in read('/proc/self/mountinfo').splitlines()}
    need({p for p in targets if p.is_relative_to(jail)}==files|{jail,jail/'proc',jail/'tmp',jail/'dev/shm'})
def enter_root(mark,uid):
    mark('namespace')
    new_mounts()
    if uid==26001:
        # Browser sees no observer helpers, fixture files or Node executable.
        mount('tmpfs',jail/'opt/check','tmpfs',15,'mode=0555,size=4K')
    mark('pivot')
    os.chdir(jail)
    libc=ctypes.CDLL(None)
    # x86-64 pivot_root. No open directory FD is retained across this boundary.
    need(libc.syscall(155,b'.',b'old')==0)
    mark('detach')
    os.chdir('/')
    need(libc.umount2(b'/old',2)==0)
    mark('root')
    need(os.statvfs('/').f_flag&os.ST_RDONLY)
    need(not P('/run').exists() and not P('/var').exists() and not list(P('/old').iterdir()))
    os.chdir('/opt/check')
    need({x.name for x in P('.').iterdir()}==(set() if uid==26001 else {'node','observe.mjs','driver.mjs','relay.mjs'}))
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

# A child can only report ordered milestones before exec on a dedicated
# CLOEXEC pipe. EOF alone is insufficient. Also require the live kernel exe.
MILESTONES=('fds','namespace','pivot','detach','root','caps','uid','proc','exec')
def exited(pid):
    return os.waitid(os.P_PID,pid,os.WEXITED|os.WNOHANG|os.WNOWAIT) is not None
def handoff(role,pid,receive,alive,same):
    stage(role+'-setup')
    for i,name in enumerate(MILESTONES):
        need(receive()==bytes([65+i]))
        stage(role+'-'+name)
    need(receive()==b'')
    stage(role+'-early-exit')
    need(alive(pid))
    stage(role+'-image')
    need(same(pid))
def isolated_child(uid,argv,links):
    role='chrome' if uid==26001 else 'observer'
    stage(role+'-fork')
    rx,tx=os.pipe2(os.O_CLOEXEC)
    pid=os.fork()
    if pid:
        os.close(tx)
        deadline=time.monotonic()+4
        def receive():
            need(select.select([rx],[],[],max(0,deadline-time.monotonic()))[0])
            return os.read(rx,1)
        try:
            exe=BIN if role=='chrome' else ROOT/'node'
            handoff(role,pid,receive,lambda p:not exited(p),lambda p:(P('/proc',str(p),'exe')).samefile(exe))
        finally:os.close(rx)
        return pid
    try:
        import fcntl
        trace=fcntl.fcntl(tx,fcntl.F_DUPFD_CLOEXEC,40)
        def mark(name):
            need(os.write(trace,bytes([65+MILESTONES.index(name)]))==1)
        mark('fds')
        copies=[fcntl.fcntl(fd,fcntl.F_DUPFD_CLOEXEC,40) for fd in links]
        fd=os.open('/dev/null',os.O_RDWR)
        for j in range(3):os.dup2(fd,j)
        for j,src in enumerate(copies,3):os.dup2(src,j)
        os.closerange(3+len(copies),trace)
        os.closerange(trace+1,1048576)
        need(not os.get_inheritable(trace))
        need(all(stat.S_ISFIFO(os.fstat(i).st_mode) for i in range(3,3+len(copies))))
        enter_root(mark,uid)
        mark('caps')
        libc=ctypes.CDLL(None)
        for cap in range(int(read('/proc/sys/kernel/cap_last_cap'))+1):need(libc.prctl(24,cap,0,0,0)==0)
        mark('uid')
        os.setgroups([]);os.setresgid(uid,uid,uid);os.setresuid(uid,uid,uid)
        need(libc.prctl(38,1,0,0,0)==0)
        mark('proc')
        need(not P('/proc/1').exists() and not P('/proc',str(os.getppid())).exists())
        need(all(int(p.name)==os.getpid() for p in P('/proc').glob('[0-9]*')))
        home='/tmp/h'+str(uid)
        mark('exec')
        os.execve(argv[0],argv,dict(HOME=home,TMPDIR=home,LANG='C.UTF-8',TZ='America/New_York',PATH='/usr/bin:/bin'))
    except BaseException:
        try:os.write(trace,b'!')
        except BaseException:pass
    finally:os._exit(1)
def stage(code):
    global phase
    phase=code
def witness(boundary):
    def at(label):stage(boundary+'-'+label)
    at('policy')
    checknet()
    at('tree')
    ps=procs()
    need({os.getpid(),browser,observer}<=ps and len(ps)<=80)
    at('parents')
    need(ns(browser,'net')==ns(observer,'net')==local and ns(browser,'user')==ns('self','user'))
    need(ns(observer,'user')==ns('self','user'))
    at('images')
    need(identity(P('/proc',str(browser),'exe').stat())==baseline[0])
    need(P('/proc',str(observer),'exe').samefile('node'))
    at('apparmor')
    need(read(P('/proc',str(browser),'attr/current')).split(' (')[0] in ('chrome','/opt/google/chrome/chrome'))
    at('pids')
    ns0=ns(browser,'pid'); render=0
    for pid in ps-{os.getpid()}:
        at('uid')
        p=P('/proc',str(pid))
        s=status(p);uid=26002 if pid==observer else 26001
        need(all(list(map(int,s[k].split()))==[uid]*4 for k in ('Uid','Gid')))
        need(int(s['NoNewPrivs'])==1 and not s['Groups'].strip())
        at('flags')
        args=(p/'cmdline').read_bytes().split(b'\0')
        need(not any(a.split(b'=')[0] in forbidden for a in args))
        at('mount')
        need(ns(pid,'mnt')==ns(observer if pid==observer else browser,'mnt')!=ns('self','mnt'))
        if pid in (browser,observer):need((p/'root').samefile(jail))
        if b'--type=renderer' in args:
            at('renderer-image')
            need((p/'exe').samefile(BIN))
            at('renderer-user')
            need(ns(pid,'user')!=ns(browser,'user'))
            at('renderer-pid')
            need(ns(pid,'pid')!=ns0)
            at('renderer-net')
            need(ns(pid,'net')!=local)
            at('renderer-map')
            need(all(list(map(int,read(p/f).split()))==[uid,uid,1] for f in ('uid_map','gid_map')))
        at('net')
        netns=ns(pid,'net')
        if netns!=local:
            need(ns(pid,'user')!=ns('self','user'))
            nested_net(p)
        at('threads')
        for task in (p/'task').iterdir():
            tid=int(task.name)
            need(ns(tid,'net')==netns and ns(tid,'mnt')==ns(pid,'mnt'))
            info=status(task)
            need(not any(int(info[k],16)&((1<<12)|(1<<13)) for k in ('CapEff','CapPrm','CapInh','CapAmb')))
        need(ns(pid,'net')==netns)
        at('caps')
        if ns(pid,'user')==ns('self','user'):
            need(all(int(s[k],16)==0 for k in ('CapEff','CapPrm','CapAmb','CapBnd','CapInh')))
        if b'--type=renderer' in args:
            at('renderer-seccomp')
            tasks=list((p/'task').iterdir());need(tasks)
            for task in tasks:
                info=status(task)
                need(int(info['Seccomp'])==2 and int(info['Seccomp_filters'])>int(status(P('/proc',str(browser)))['Seccomp_filters']))
                need(int(info['NoNewPrivs'])==1 and all(int(info[k],16)==0 for k in ('CapEff','CapPrm','CapAmb','CapInh')))
            render+=1
    at('renderer-count')
    need(render>0)
    at('stable')
    need(procs()==ps)
    at('listener')
    listening=[l.split()[1] for f in ['tcp','tcp6'] for l in read('/proc/net/'+f).splitlines()[1:] if l.split()[3]=='0A']
    need(listening==([] if boundary in ('blank','inputs') else ['0100007F:%04X'%19665]))
    peers()
def peers():
    left,right=exited(browser),exited(observer)
    if left or right:
        stage(phase+('-both-exit' if left and right else '-chrome-exit' if left else '-observer-exit'))
        need(False)
def expect(word,label):
    stage(label)
    peers()
    try:need(line()==word)
    except Exception:
        peers()
        raise
    peers()
def allow(fd):
    peers()
    need(os.write(fd,b'ok\n')==3)
def release(fd):
    stage('blank-transfer')
    try:
        os.set_blocking(fd,False)
        deadline=time.monotonic()+4
        for name in ('index.html','runs.js','pins.json'):
            size,pin=SUPPORT[name]
            data=(ROOT/name).read_bytes()
            if len(data)!=size or hashlib.sha256(data).hexdigest()!=pin:reject('@/'+name,'digest')
            buf=memoryview(data)
            while buf:
                need(select.select([],[fd],[],max(0,deadline-time.monotonic()))[1])
                written=os.write(fd,buf[:4096]);need(written>0)
                buf=buf[written:]
    finally:os.close(fd)
def gate(y,payload):
    expect('observer:0','observer-init')
    allow(y)
    expect('version:0','blank-version')
    allow(y)
    expect('blank:0','blank-devtools')
    witness('blank')
    stage('blank-digest')
    verify_binary(True)
    stage('blank-authorize')
    allow(y)
    release(payload)
    expect('inputs:0','fixture-inputs')
    witness('inputs')
    stage('fixture-bind-permit')
    allow(y)
    expect('bound:0','fixture-bind')
    allow(y)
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
    stage('os-platform')
    def expired(*unused):raise TimeoutError()
    signal.signal(signal.SIGALRM,expired)
    signal.alarm(90)
    need(sys.version_info>=(3,12) and hasattr(os,'unshare') and hasattr(os,'CLONE_NEWNS'))
    need(os.geteuid()==0 and os.uname().machine=='x86_64' and ns(1,'net')!=ns('self','net'))
    need(read('/proc/self/cgroup').startswith('0::/system.slice/runs-'))
    group=P('/sys/fs/cgroup'+read('/proc/self/cgroup')[3:])
    need(procs()=={os.getpid()})
    stage('os-cgroup')
    policies=policy_ids()
    stage('os-private-net')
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
    stage('os-apparmor')
    need(os.path.exists('/sys/module/apparmor') and read('/sys/module/apparmor/parameters/enabled')=='Y')
    stage('os-firewall')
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
    stage('os-policy')
    checknet()
    stage('os-families')
    for family in (socket.AF_INET6,socket.AF_VSOCK):
        try:socket.socket(family,socket.SOCK_STREAM)
        except OSError as e:need(e.errno in (1,97))
        else:raise ValueError()
    # UID is attached to each listening socket at its creation.
    stage('os-canary-bind')
    traps=[]
    os.seteuid(26002)
    for port in (19665,19666):
        s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        s.bind(('127.0.0.1',port));s.listen(1);traps.append(s)
    os.seteuid(0)
    stage('os-canary')
    check(traps)
    prepare()
    verify_binary(False)
    stage('os-pipes')
    forbidden=set(b'--no-sandbox --disable-setuid-sandbox --disable-namespace-sandbox --disable-seccomp-filter-sandbox --disable-gpu-sandbox --single-process --remote-debugging-port'.split())
    a,b=os.pipe();c,d=os.pipe();r,w=os.pipe();x,y=os.pipe();page,payload=os.pipe()
    browser=isolated_child(26001,[chrome,'--headless=new','--remote-debugging-pipe','--no-first-run','--no-default-browser-check',
        '--disable-background-networking','--disable-component-update','--disable-sync','--disable-quic','--disable-breakpad',
        '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1','--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
        '--user-data-dir=/tmp/h26001/profile','about:blank'],[a,d])
    observer=isolated_child(26002,['./node','observe.mjs'],[b,c,w,x,page])
    for f in (a,b,c,d,w,x,page):os.close(f)
    gate(y,payload)
    sequence=['sealed:0']
    n=0
    for i,count in enumerate((5,3,2,3,3)):
        for _ in range(count):sequence.append('request:'+str(n));n+=1
        sequence.append('sample:'+str(i))
    sequence.append('finish:3')
    for step in sequence:
        boundary='sealed' if step=='sealed:0' else 'live'
        expect(step,boundary+'-checkpoint')
        witness(boundary)
        if step in ('sealed:0','finish:3'):
            stage(boundary+'-digest')
            verify_binary(True)
        stage(boundary+'-authorize')
        allow(y)
    stage('live-complete')
    need(line()=='done' and os.waitpid(observer,0)[1]==0 and os.read(r,1)==b'')
    stage('live-shutdown')
    need(not exited(browser))
    stage('cleanup')
    os.kill(browser,signal.SIGTERM)
    need(os.waitstatus_to_exitcode(os.waitpid(browser,0)[1]) in (0,-signal.SIGTERM))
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
    print('PASS sandbox loopback controls=25 loaders=4 reloads=3 reads=6 command=1 mirror=hidden withdrawal=hidden drained=1')
if __name__=='__main__':
    stage('runner')
    try:run()
    except Rejected as failure:
        print(failure.args[0],flush=True)
        sys.exit(1)
    except BaseException:
        print(phase,flush=True)
        sys.exit(1)
