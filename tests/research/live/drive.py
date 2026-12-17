from __future__ import print_function
import os, signal, subprocess as sp, sys, tempfile, time

if (os.getenv('CA_DISPOSABLE') != '1' or os.getuid()==0 or
    not os.path.isfile('/tmp/ca-keychain-study-guest') or
    sp.check_output(['sw_vers','-productVersion']).strip()!=b'10.9.5'):
    sys.exit(2)

kc=sys.argv[1]+'/study.keychain'
system='/Library/Keychains/System.keychain'
admin=['sudo','-n','security']
user=['security']
logs={}
listeners={}
hosts={'l':'localhost','a':'allowed.test','w':'wrong.invalid'}
events=open('events.tsv','w')
rows=open('live.tsv','w')
def emit(f,*words):
    line='\t'.join(map(str,words))
    print(line,file=f)
    print('LIVE' if f is rows else 'EVENT',line)
emit(events,'kind','actor','start','end','rc_or_event','command')
emit(rows,'phase','client','host','edit_end','target_ms','start','finish','status','result')
def launch(kind):
    logs.setdefault(kind,tempfile.TemporaryFile())
    return sp.Popen(['live/listener',kind],stdin=sp.PIPE,stdout=sp.PIPE,
                    stderr=logs[kind],close_fds=True)
def ready(proc):
    if proc.stdout.readline().split()!=[b'ready',str(os.getuid()).encode(),str(os.geteuid()).encode()]:
        raise RuntimeError('bad listener')
def send(proc,query):
    proc.stdin.write(query.encode())
    proc.stdin.flush()
def edit(label,args):
    start=time.time()
    rc=sp.call(args)
    end=time.time()
    emit(events,'edit',label,'%.6f'%start,'%.6f'%end,rc,' '.join(args).replace(kc,'TRIAL'))
    if rc: raise RuntimeError(label)
    return end
def sample(label,end,baseline=False):
    queries='law' if baseline else 'la'
    pending=[]
    for delay in ([0] if baseline else [0,5,20,100,1000]):
        wait=end+delay*.001-time.time()
        if wait>0: time.sleep(wait)
        for kind,proc in sorted(listeners.items()):
            send(proc,queries)
            pending.append((delay,kind,proc))
        fresh=launch('fresh')
        send(fresh,queries)
        fresh.stdin.close()
        pending.append((delay,'fresh',fresh))
    for delay,kind,proc in pending:
        if kind=='fresh': ready(proc)
        for q in queries:
            result=proc.stdout.readline().decode().strip().split('\t')
            if len(result)!=4: raise RuntimeError('listener lost')
            emit(rows,label,kind,hosts[q],'%.6f'%end,delay,*result)
            if result[2]!='0' or result[3] not in ('1','3','4','5','6'):
                raise RuntimeError('invalid evaluation')
            accepted=result[3] in ('1','4')
            if baseline and accepted!=(label=='trusted' and q!='w'):
                raise RuntimeError('invalid control '+label)
        if kind=='fresh' and proc.wait(): raise RuntimeError('fresh failed')
def trial(label,args):
    sample(label,edit(label,args))
root='fixtures/root.pem'
issuer='fixtures/issuer.pem'
trust=admin+['add-trusted-cert','-d','-k',system,'-r','trustRoot',root]
deny=admin+['add-trusted-cert','-d','-k',system,'-r','deny']
clear=admin+['remove-trusted-cert','-d',issuer]
original=[line.strip().strip('"') for line in sp.check_output(user+['list-keychains','-d','user']).decode().splitlines() if line.strip()]
print('initial keychain count',len(original))
try:
    for kind in ('loop','idle','plain'):
        listeners[kind]=launch(kind)
        ready(listeners[kind])
    sample('unknown',time.time(),True)
    trial('admin-enable',trust)
    # Establish trusted initial state in a new cohort. Keep the old
    # cohort's admin-enable observations including stale rejections.
    for kind,proc in list(listeners.items()):
        proc.stdin.close()
        if proc.wait(): raise RuntimeError('first cohort failed')
        listeners[kind]=launch(kind)
        ready(listeners[kind])
    print('restarted listeners after admin-enable')
    sample('trusted',time.time(),True)
    trial('admin-scope',deny+['-p','ssl','-s','localhost',issuer])
    trial('admin-global',deny+[issuer])
    trial('admin-clear',clear)
    os.kill(listeners['loop'].pid,signal.SIGSTOP)
    try:
        end=edit('suspended',deny+[issuer])
        time.sleep(.1)
    finally:
        os.kill(listeners['loop'].pid,signal.SIGCONT)
    sample('suspended',end)
    edit('burst-clear',clear)
    edit('burst-deny',deny+[issuer])
    trial('burst-last-clear',clear)
    trial('delete-object',admin+['delete-certificate','-Z',open('fixtures/issuer.sha1').read().strip(),system])
    trial('create',user+['create-keychain','-p','',kc])
    trial('unlock',user+['unlock-keychain','-p','',kc])
    trial('user-deny',user+['add-trusted-cert','-r','deny','-p','ssl','-k',kc,root])
    trial('lock',user+['lock-keychain',kc])
    trial('unlock-again',user+['unlock-keychain','-p','',kc])
    trial('search-system',user+['list-keychains','-d','user','-s',system])
    trial('search-both',user+['list-keychains','-d','user','-s',kc,system])
    trial('user-clear',user+['remove-trusted-cert',root])
    trial('delete',user+['delete-keychain',kc])
    trial('admin-disable',admin+['remove-trusted-cert','-d',root])
    trial('delete-root',admin+['delete-certificate','-Z',open('fixtures/root.sha1').read().strip(),system])
finally:
    restored=sp.call(user+['list-keychains','-d','user','-s']+original)
    if [line.strip().strip('"') for line in sp.check_output(user+['list-keychains','-d','user']).decode().splitlines() if line.strip()] != original: restored=1
    for kind,proc in listeners.items():
        proc.stdin.close()
        status=proc.wait()
        emit(events,'exit',kind,'-','-',status,'-')
        log=logs[kind]
        log.seek(0)
        for line in log:
            stamp,code=line.decode().split()
            emit(events,'callback',kind,stamp,stamp,code,'-')
if restored or any(p.returncode for p in listeners.values()): raise RuntimeError('cleanup')
print('COMPLETE native')
