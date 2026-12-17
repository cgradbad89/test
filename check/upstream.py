"""Unprivileged preparation. Never invoke a package script, installer or browser."""
from pathlib import Path as P
import hashlib,io,os,time,subprocess,sys,tarfile,tempfile
VERSION='159.0.8154.107-1'
PRIMARY='EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796'
SIGNER='0E225917414670F4442C250DFD533C07C264648F'
KEY='54dea5f6c2a26091578cf52a999cebc6b64df478d37ad4dce96376b711e3b27c'
RELEASE='5c4bebbf4b239e5e2591bd1c567b01021fca214b301d08d4e2e0c6f4bfae245e'
INDEX='fed7f823090322fdd05bb579dff82f8fb1d05ea3349ba0bc29c44fd383b09b84'
SIZE=151215876
DEB='eba0cc859cf5a41516fc74caffcfda5630da3a44cb89742500fd172424685fb2'
NAME='pool/main/g/google-chrome-stable/google-chrome-stable_159.0.8154.107-1_amd64.deb'
ORIGIN='https://dl.google.com/linux/chrome/deb/'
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
def need(ok):
    if not ok:raise ValueError('closed')
def sha(data):return hashlib.sha256(data).hexdigest()
def validate_status(status):
    records=[x.split() for x in status.splitlines()]
    good=[x for x in records if x[:2]==['[GNUPG:]','VALIDSIG']]
    need(len(good)==1 and len(good[0])==12 and good[0][2]==SIGNER and good[0][-1]==PRIMARY)
    need(good[0][4]=='1797528738' and 1797528738<=time.time()<1830876781)
    need(all(x[2:] in [[stamp] for stamp in ('1555048520','1579833932','1658427182','1729865503','1771082712')]
             for x in records if x[:2]==['[GNUPG:]','KEYEXPIRED']))
    need(good[0][9]=='8' and good[0][10]=='01')
    need(sum(x[:2]==['[GNUPG:]','NEWSIG'] for x in records)==1)
    need(all(len(x)>=2 and x[0]=='[GNUPG:]' and x[1] in
             ('NEWSIG','KEYEXPIRED','KEY_CONSIDERED','SIG_ID','GOODSIG','VALIDSIG') for x in records))
def verify_snapshot(proof,tmp):
    key,release,index=(proof/n for n in ('signing.asc','InRelease','Packages'))
    need(sha(key.read_bytes())==KEY and sha(release.read_bytes())==RELEASE and sha(index.read_bytes())==INDEX)
    g=tmp/'public.gpg'
    subprocess.run(['gpg','--no-options','--homedir',str(tmp),'--batch','--no-autostart',
                    '--dearmor','--output',str(g),str(key)],check=True,timeout=4,stderr=subprocess.DEVNULL)
    result=subprocess.run(['gpgv','--homedir',str(tmp),'--keyring',str(g),'--status-fd','1',str(release)],
                          check=True,timeout=4,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
    validate_status(result.stdout)
    records=release.read_text().split('\nSHA256:\n')
    need(len(records)==2)
    found=[row.split() for row in records[1].splitlines() if row.endswith(' main/binary-amd64/Packages')]
    need(found==[[INDEX,str(index.stat().st_size),'main/binary-amd64/Packages']])
    entries=[x for x in index.read_text().split('\n\n') if x.startswith('Package: google-chrome-stable\n')]
    need(len(entries)==1)
    for k,v in dict(Architecture='amd64',Version=VERSION,Size=str(SIZE),Filename=NAME,SHA256=DEB).items():
        need([r for r in entries[0].splitlines() if r.startswith(k+':')]==[k+': '+v])
def checked_deb(f):
    need(os.fstat(f.fileno()).st_size==SIZE)
    f.seek(0)
    h=hashlib.sha256()
    while part:=f.read(1048576):h.update(part)
    need(h.hexdigest()==DEB)
    f.seek(0)
def ar(f):
    need(f.read(8)==b'!<arch>\n')
    for name in ('debian-binary','control.tar.xz','data.tar.xz'):
        header=f.read(60)
        need(len(header)==60 and header[-2:]==bytes([96,10]) and header[:16].decode().strip().rstrip('/')==name)
        size=int(header[48:58]);need(size>0)
        if name=='debian-binary':need(size==4 and f.read(4)==b'2.0\n')
        if name=='control.tar.xz':
            need(size<=65536)
            with tarfile.open(fileobj=io.BytesIO(f.read(size)),mode='r:xz') as tf:
                records=[m for m in tf if m.name=='./control']
                need(len(records)==1 and records[0].isreg() and records[0].size<=8192)
                lines=tf.extractfile(records[0]).read().decode().splitlines()
                for line in ('Package: google-chrome-stable','Version: '+VERSION,'Architecture: amd64'):need(lines.count(line)==1)
        if name=='data.tar.xz':
            need(f.tell()+size+size%2==SIZE)
            return
        if size%2:need(f.read(1)==b'\n')
def project(f,dest):
    # Destination names come only from FILES. No tar path is used for writes.
    names={'./opt/google/chrome/'+k:k for k in FILES}
    seen=set();count=total=0
    with tarfile.open(fileobj=f,mode='r|xz') as tf:
        for m in tf:
            count+=1;total+=m.size
            need(count<=4096 and 0<=m.size and total<=768*1024*1024)
            if m.name not in names:continue
            label=names[m.name]
            size,pin=FILES[label]
            need(label not in seen and m.isreg() and not m.issparse() and m.size==size)
            seen.add(label)
            src=tf.extractfile(m);h=hashlib.sha256();length=0
            out=dest/label
            with out.open('xb') as dst:
                while block:=src.read(1048576):
                    h.update(block);length+=len(block);dst.write(block)
            need(h.hexdigest()==pin and length==size)
            out.chmod(0o500 if label in ('chrome','chrome_crashpad_handler') else 0o400)
    need(seen==set(FILES))
EXTRA={'DejaVuSans-Bold.ttf': ('./usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf', 708920, '5c1247acef7f2b8522a31742c76d6adcb5569bacc0be7ceaa4dc39dd252ce895'), 'DejaVuSans.ttf': ('./usr/share/fonts/truetype/dejavu/DejaVuSans.ttf', 759720, 'ae7b7855e115a5966d8b1b3f80f254ccc117ec86f9965e202ee2940453837280'), 'New_York': ('./usr/share/zoneinfo/America/New_York', 3552, 'e9ed07d7bee0c76a9d442d091ef1f01668fee7c4f26014c0a868b19fe6c18a95'), 'node': ('node-v22.24.0-linux-x64/bin/node', 124721368, '72e21d4997cdf1d1b4046a02d2d8556a5efae6d1d734d077674bc6b1e83a117e')}
PACKS=(
    ('node','https://nodejs.org/dist/v22.24.0/node-v22.24.0-linux-x64.tar.xz',31188248,'d97f6cf3dcda8aac8401ffc168b0e6b6debb387a10816752e40e4bc88de33fa2',('node',)),
    ('font','https://archive.ubuntu.com/ubuntu/pool/main/f/fonts-dejavu/fonts-dejavu-core_2.37-8_all.deb',835172,'40049660c194f3b8a2541fc7369efebb10e9f94bdac836a2f38fafedd10fa73a',('DejaVuSans.ttf','DejaVuSans-Bold.ttf')),
    ('zone','https://archive.ubuntu.com/ubuntu/pool/main/t/tzdata/tzdata_2024a-2ubuntu1_all.deb',273318,'f5bca0c788a4fc465c435f7e8a54b2594e9cbf1a22abb263a59e393f1cb666e1',('New_York',)))
def checked(path,size,pin):
    with path.open('rb') as f:
        need(os.fstat(f.fileno()).st_size==size and hashlib.file_digest(f,'sha256').hexdigest()==pin)
def unpack(tf,labels,dest):
    names={EXTRA[n][0]:n for n in labels}
    seen=set();total=0
    for count,m in enumerate(tf,1):
        total+=m.size
        need(count<=32768 and 0<=m.size and total<=512*1024*1024)
        if m.name not in names:continue
        key=names[m.name];_,size,pin=EXTRA[key]
        need(key not in seen and m.isreg() and not m.issparse() and m.size==size)
        seen.add(key)
        with tf.extractfile(m) as src,(dest/key).open('xb') as out:
            h=hashlib.sha256();written=0
            while b:=src.read(1048576):
                h.update(b);out.write(b);written+=len(b)
            need(written==size and h.hexdigest()==pin)
    need(seen==set(labels))
def support(tmp,dest):
    for i,(label,url,size,digest,names) in enumerate(PACKS):
        try:
            path=tmp/label
            response=subprocess.run(['/usr/bin/curl','-q','--proto','=https','--max-time','18' if i==0 else '8',
                '--connect-timeout','6','--retry','0','--max-filesize',str(size),'--silent','--fail','--output',str(path),
                '--write-out','%{http_code}',url],check=True,timeout=20,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
            need(response.stdout==b'200')
            checked(path,size,digest)
            if label=='node':
                with tarfile.open(path,mode='r|xz') as tf:unpack(tf,names,dest)
            else:
                # Emits an inert tar stream. No maintainer scripts, install or filesystem extraction.
                data=subprocess.run(['/usr/bin/dpkg-deb','--fsys-tarfile',str(path)],check=True,timeout=4,
                                    stdout=subprocess.PIPE,stderr=subprocess.DEVNULL).stdout
                need(len(data)<16*1024*1024)
                with tarfile.open(fileobj=io.BytesIO(data),mode='r:') as tf:unpack(tf,names,dest)
            checked(path,size,digest)
        except BaseException:return 71+i
    return 0
def main():
    os.umask(0o077)
    code=63
    try:
        need(os.geteuid()!=0)
        dest=P(sys.argv[1]).resolve(strict=True)
        need(dest.stat().st_uid==os.getuid() and (dest.stat().st_mode&0o777)==0o700 and not list(dest.iterdir()))
        (dest/'locales').mkdir()
        with tempfile.TemporaryDirectory(dir=dest) as t:
            tmp=P(t);pkg=tmp/'payload.deb'
            verify_snapshot(P('../proof'),tmp)
            code=64
            result=subprocess.run(['/usr/bin/curl','-q','--proto','=https','--max-time','50','--connect-timeout','10',
              '--retry','0','--max-filesize',str(SIZE),'--silent','--fail','--output',str(pkg),
              '--write-out','%{http_code}',ORIGIN+NAME],check=True,timeout=55,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
            need(result.stdout==b'200')
            code=65
            with pkg.open('rb') as f:
                checked_deb(f)
                code=66
                ar(f);project(f,dest)
                checked_deb(f)
            return support(tmp,dest)
    except BaseException:return code
if __name__=='__main__':sys.exit(main())
