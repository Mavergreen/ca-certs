# Disposable Mavericks VM only. Python 2.7 from /usr/bin.
from __future__ import print_function
import glob, hashlib, os, plistlib, re, ssl, subprocess, sys, tempfile, time

def require(ok, reason):
    if not ok:
        raise SystemExit('INVALID ' + reason)

def digest(path):
    return hashlib.sha256(open(path, 'rb').read()).hexdigest()

def validate(expected, observed):
    require(expected and expected == observed, 'sentinel changed')

if sys.argv[1:] == ['check-control']:
    validate('sentinel', 'altered')
    sys.exit(0)

profile = sys.argv[1]
tree = '/usr/local/mavergreen/ca-certs'
receipt = '/usr/local/mavergreen/var/ca-certs/receipt'
aqua_receipt = '/private/var/db/receipts/Wowfunhappy.AquaTransport.ModernRootCertificates.plist'
marker = '/tmp/ca-keychain-study-guest'
require(profile in ('stock','aqua','current','both-orders','separate') and
        os.environ.get('CA_DISPOSABLE') == '1' and os.path.isfile(marker) and
        os.getuid() == os.geteuid() != 0 and
        subprocess.check_output(['/usr/bin/sw_vers','-productVersion']).strip() == '10.9.5' and
        not any(os.path.lexists(p) for p in (tree, receipt, aqua_receipt)),
        'fresh disposable 10.9.5 guest required')
os.environ['PATH'] = '/usr/bin:/bin:/usr/sbin:/sbin'
os.environ['LC_ALL'] = 'C'
pins = {
    'old.pkg':'08194058d9c4b59b4522d5d9b60a2891403d5daf7801793981fe3fd3438a9d4c',
    'next.pkg':'1d5cce629e3f5bf5d7e982be9e1b3be3b98388e2d7a98f578997d037ef83b78b',
    'current.pkg':'e5c5978940c0511dea06a1521768dcfa94a8e3291d557bac2c18b1228318bdbe',
    'archive.tar.gz':'fefecc32b7549183dde14f3624b1b3c2896a3bdfde2a59aa92f742ee55bbbd48',
}
for path, expected in pins.items():
    if path in ('old.pkg','next.pkg') and not os.path.exists(path):
        continue
    require(digest(path)==expected, 'input checksum mismatch '+path)
os.mkdir(marker + '.started')
tmp = tempfile.mkdtemp(dir='/private/tmp')
syskc = '/Library/Keychains/System.keychain'
sudo = ['sudo','-n','-H']
sec = ['security']
root = sudo + sec
fixtures = '../../trust-cases/certs/'
chains = 'provision/chains/'
epoch = str(int(open(chains+'epoch').read()))
right = ['authorizationdb','write','com.apple.trust-settings.user']
userkc = tmp+'/controls.keychain'
managed = tmp+'/Mavergreen.keychain'
phase = 'pristine'

def run(cmd, data='', codes=(0,), quiet=False):
    start = time.time()
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, err = p.communicate(data)
    if not quiet or p.returncode not in codes:
        print('EXEC', phase, ' '.join(cmd).replace(tmp, 'TMP').replace(os.environ.get('HOME','/var/empty'), 'HOME'),
              'rc=%d ms=%.1f' % (p.returncode, (time.time()-start)*1000))
    if p.returncode not in codes:
        print('error',err[:350].replace(tmp, 'TMP').replace(os.environ.get('HOME','/var/empty'), 'HOME'))
        raise SystemExit('INVALID command failed')
    return out, p.returncode

def read(cmd):
    return run(cmd,quiet=True)[0]

def kcids(kc, actor=[]):
    out = read(actor+sec+['find-certificate','-a','-Z']+kc)
    return sorted(re.findall(r'^SHA-1 hash: ([0-9A-Fa-f]{40})',out,re.M))

def fingerprint(pem):
    return hashlib.sha1(ssl.PEM_cert_to_DER_cert(open(pem).read())).hexdigest().upper()

def settings(domain):
    path = tmp+'/'+phase+domain+'.plist'
    read(sec+['trust-settings-export']+(['-d'] if domain=='admin' else [])+[path])
    return plistlib.readPlistFromString(read(['plutil','-convert','xml1','-o','-',path]))['trustList']

def probe(actor, label, host, files):
    cmd = actor+['provision/replay',epoch,host]+files
    out, rc = run(cmd,codes=(0,1),quiet=True)
    print('REPLAY',profile,phase,label,host,rc,out.strip(),sep='\t')
    return rc, out

def replay():
    rows = open(chains+'manifest.tsv').read().splitlines()
    require(rows,'missing chains')
    for line in rows:
        label, host, http, expected = line.split('\t')
        files = sorted(glob.glob(chains+label+'/*.der'))
        require(','.join(map(digest,files)) == expected, 'chain hash mismatch')
        for actor in ([],sudo):
            probe(actor,label,host,files)

def acquire():
    for target in ('latest/download/ca-certs.xml','download/3.135.0-mavericks.8/ca-certs-3.135.0-mavericks.8.pkg'):
        cmd = ['/usr/bin/curl','-q','--noproxy','*','-fsSL','--proto','=https','-m','25','-o','/dev/null',
               '-w','%{http_code} %{num_redirects} %{size_download} %{time_total}',
               'https://github.com/Mavergreen/ca-certs/releases/'+target]
        out, rc = run(cmd, codes=range(101))
        print('ACQUIRE',profile,phase,target,rc,out)

def snapshot(name, compare=True, sites=True):
    global phase, sentinel
    phase = name
    system = kcids([syskc])
    admin, user = settings('admin'), settings('user')
    observed = (admin.get(r1),user.get(r1),r2 in system)
    require(all(observed), 'missing sentinel')
    if compare:
        validate(sentinel, observed)
    else:
        sentinel = observed
        try:
            validate(sentinel, observed[:2]+(False,))
        except SystemExit:
            print('CONTROL altered sentinel rejected')
        else:
            raise SystemExit('INVALID sentinel check')
    claims = open(receipt).read().splitlines() if os.path.exists(receipt) else []
    print('STATE',profile,name,'system',len(system),'admin',len(admin),'user',len(user),
          'admin-without-system-object',len(set(admin)-set(system)),
          'receipt',digest(receipt) if claims else 'none')
    for key, ids in [('physical',system),('admin',sorted(admin)),('user',sorted(user)),('receipt',sorted(claims))]:
        pool = set(ids)
        for sign,delta in [('+',pool-previous.get(key,set())),('-',previous.get(key,set())-pool)]:
            items = sorted(d for d in delta if key!='receipt' or re.match(r'^\S+ [A-F0-9]{40}$',d))
            for offset in range(0,len(items),60):
                print('DELTA',profile,name,key,sign,','.join(items[offset:offset+60]))
        previous[key] = pool
    for sha in sorted(aqua):
        print('OWNER',profile,name,sha,int(sha in system),int(sha in admin),
              ','.join(c.split()[0] for c in claims if c.endswith(' '+sha)) or '-',sep='\t')
    if sites:
        replay()
    return set(system), admin, user

def install(pkg, name):
    print('INSTALL',name, digest(pkg))
    run(sudo+['installer','-pkg',pkg,'-target','/'])
    require('keychain yes' in open(receipt).read().splitlines(),'no installation receipt')
    return snapshot(name)

def uninstall(name):
    run(sudo+['/usr/local/bin/mavergreen','uninstall','ca-certs'])
    require(not os.path.exists(receipt) and not os.path.exists(tree),'uninstall incomplete')
    return snapshot(name)

def add(sha,kc=syskc):
    kind, path = aqua[sha]
    options = ['trustRoot'] if kind=='trust' else ['deny','-p','ssl']
    run(root+['add-trusted-cert','-d','-r']+options+['-k',kc,path])

def simulate(name):
    print('SIMULATION AquaTransport roots and synthetic receipt only')
    present = kcids([syskc])
    for sha in sorted(aqua):
        if sha not in present:
            add(sha)
    run(sudo+['tee',aqua_receipt],plistlib.writePlistToString({'simulation':name}))
    return snapshot(name)

def save_list():
    raw = read(sec+['list-keychains','-d','user'])
    paths = re.findall(r'^\s*"([^"]+)"\s*$',raw,re.M)
    require(len(paths)==len(raw.strip().splitlines()), 'unparsed keychain list')
    return paths

def set_list(paths):
    run(sec+['list-keychains','-d','user','-s']+paths,quiet=True)
    require(paths==save_list(),'search list mismatch')

def controls():
    run(root+['add-trusted-cert','-d','-r','trustRoot','-k',syskc,fixtures+'r1.pem'])
    run(root+['add-certificates','-k',syskc,fixtures+'r2.der'])
    run(sec+['create-keychain','-p','',userkc])
    run(sec+['unlock-keychain','-p','',userkc])
    set_list([userkc]+original)
    before = read(root+['authorizationdb','read',right[-1]])
    require(plistlib.readPlistFromString(before),'authorization right missing')
    try:
        run(root+right+['allow'])
        run(sec+['add-trusted-cert','-r','deny','-p','ssl','-k',userkc,fixtures+'r1.pem'])
    finally:
        run(root+right,before)
    def normalized(data):
        d = plistlib.readPlistFromString(data)
        for key in ('created','modified','version'):
            d.pop(key,None)
        return d
    require(normalized(before)==normalized(read(root+['authorizationdb','read',right[-1]])),
            'authorization right restore failed')
    files = [fixtures+'leaf-r1.der', fixtures+'r1.der']
    rc, out = probe([], 'override','trust-case.test',files)
    require(rc==1 and 'result=3 ' in out, 'user denial failed')
    require(probe(sudo,'admin','trust-case.test',files)[0]==0, 'admin trust failed')
    require(probe(sudo,'wrong-name','wrong.invalid',files)[0]==1,'hostname check failed')

def separate():
    paths = save_list()
    run(sec+['create-keychain','-p','',managed])
    run(sec+['unlock-keychain','-p','',managed])
    set_list([managed]+paths)
    for sha in sorted(aqua):
        if aqua[sha][0]=='trust':
            add(sha,managed)
    def inspect(name):
        state = snapshot(name)
        for actor in ([],sudo):
            print('DISCOVERY',name, 'root' if actor else 'user',','.join(sorted(set(kcids([],actor)) & set(aqua))))
        print('PERSISTING',name,','.join(sorted(set(state[1]) & set(aqua))))
    inspect('listed')
    run(sec+['lock-keychain',managed])
    inspect('locked')
    run(sec+['unlock-keychain','-p','',managed])
    run(['openssl','x509','-in',aqua[isrg][1],'-outform','DER','-out',tmp+'/isrg.der'])
    run(root+['add-certificates','-k',syskc,tmp+'/isrg.der'])
    inspect('duplicate')
    set_list(paths)
    inspect('unlisted')
    run(sec+['delete-keychain',managed])
    require(not os.path.exists(managed),'managed keychain remains')
    inspect('deleted')

def unpack(name):
    target = tmp+'/'+name
    os.mkdir(target)
    run(['tar','-xzf','archive.tar.gz','-C',target])
    path, = glob.glob(target+'/ca-certs-*')
    return path

print('GUEST',profile,read(['sw_vers','-buildVersion']).strip(),os.uname()[4],os.getuid(),os.geteuid(),
      'epoch',epoch,'archive',digest('archive.tar.gz'),'replay',digest('provision/replay'))
original = save_list()
physical = kcids([syskc])
r1, r2 = map(fingerprint,[fixtures+'r1.pem',fixtures+'r2.pem'])
require(r1 not in physical and r2 not in physical,'fixtures already installed')
print('PRISTINE',','.join(physical))
previous = {}
aqua = {}
isrg = 'CABD2A79A1076A31F21D253635CB039D4329A5E8'
ecc = 'D1CBCA5DB2D52A7F693B674DE5F05A1D0C957DF0'
try:
    controls()
    baseline = snapshot('clean',False)
    standalone = unpack('alone')
    share = standalone+'/share/ca-certs/'
    for line in open(share+'aquatransport-roots.txt'):
        if line.startswith('#') or not line.strip():
            continue
        kind, sha = line.split()[:2]
        path, = glob.glob(share+'*/'+sha+'.pem')
        require(fingerprint(path)==sha, 'component certificate mismatch')
        aqua[sha] = (kind,path)
    require(len(aqua)==28 and set(aqua).isdisjoint(physical), 'unexpected AquaTransport inputs')
    require(snapshot('unpacked',sites=False)==baseline,'archive mutated trust')
    if profile=='stock':
        acquire()
        os.rename(standalone+'/var/trust',standalone+'/seed-saved')
        snapshot('no-seed')
        run([standalone+'/libexec/ca-certs-compile','--standalone'])
        require(snapshot('refreshed')==baseline,'refresh mutated trust')
    elif profile=='aqua':
        add(ecc)
        snapshot('ecc-only')
        add(isrg)
        snapshot('ecc-and-x1')
        before = simulate('aqua-first')
        acquire()
        install('current.pkg','aqua-plus-current')
        after = uninstall('aqua-remains')
        print('RESTORED',profile,after==before)
    elif profile=='current':
        install('current.pkg','current')
        acquire()
        unpack('installed')
        snapshot('unpacked-installed')
        install('current.pkg','reinstall')
        print('RESTORED',profile,uninstall('removed')==baseline)
        if os.path.exists('old.pkg') and os.path.exists('next.pkg'):
            install('old.pkg','old')
            install('next.pkg','upgrade')
            install('next.pkg','retry')
            install('old.pkg','rollback')
            print('RESTORED',profile,uninstall('rolled-back-removed')==baseline)
    elif profile=='both-orders':
        install('current.pkg','current-first')
        simulate('aqua-last')
        install('current.pkg','reconcile')
        uninstall('after-reconcile')
    else:
        separate()
finally:
    if os.path.exists(userkc):
        run(sec+['delete-keychain',userkc])
    set_list(original)
print('DONE',profile)
