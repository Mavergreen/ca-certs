from __future__ import print_function
import os,sys,time,subprocess as sp,tempfile,plistlib
assert os.environ.get('CA_CERTS_ONBOX_AUTHDB')=='1' and os.getuid()==0
exe,user,kc=sys.argv[1:]
u=['sudo','-H','-u',user]
d=tempfile.mkdtemp()
os.chmod(d,0o755)
procs=[]
def run(a): sp.check_call(a)
try:
 for label,cmd in [('user',u+[exe,'loop']),('idle',u+[exe,'idle']),('root',[exe,'loop'])]:
  f=tempfile.TemporaryFile()
  procs.append((label,f,sp.Popen(cmd,stdout=f)))
 for attempt in range(100):
  if all(os.fstat(f.fileno()).st_size>0 and p.poll() is None for _,f,p in procs):break
  time.sleep(.1)
 else:raise RuntimeError('listener failed to start')
 time.sleep(1)
 for domain,prefix,args,key in [('user',u,[],kc),('admin',[],['-d'],'/Library/Keychains/System.keychain')]:
  cert=d+'/'+domain+'.pem'
  run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-subj','/CN=Callback '+domain,'-keyout',cert+'.key','-out',cert,'-days','1'])
  os.chmod(cert,0o644)
  fp=sp.check_output(['openssl','x509','-in',cert,'-noout','-fingerprint','-sha1']).strip().split('=')[1].replace(':','')
  for i,opts in enumerate([['-r','trustRoot'],['-r','deny','-p','ssl','-s','localhost'],['-r','deny'],[]]):
   t=time.time()
   run(prefix+['security','add-trusted-cert' if opts else 'remove-trusted-cert']+args+(opts+['-k',key] if opts else [])+[cert])
   end=time.time()
   out=(os.path.dirname(kc) if prefix else d)+'/settings'+str(i)
   if sp.call(prefix+['security','trust-settings-export']+args+[out]):
    print('MEASURE',domain,i,t,end,'export unavailable')
    time.sleep(1.5)
    continue
   ts=plistlib.readPlist(out)['trustList'].get(fp)
   print('MEASURE',domain,i,'%.6f %.6f'%(t,end),[(x.get('kSecTrustSettingsResult'),x.get('kSecTrustSettingsPolicyString')) for x in ts.get('trustSettings',[])] if ts else 'absent')
   time.sleep(1.5)
  t=time.time()
  run(prefix+['security','delete-certificate','-Z',fp,key])
  print('MEASURE',domain,'delete-cert','%.6f %.6f'%(t,time.time()))
  time.sleep(1.5)
 assert all(p.poll() is None for _,f,p in procs)
finally:
 for label,f,p in procs:
  print('MEASURE listener',label,p.poll())
  if p.poll() is None:p.terminate()
  p.wait()
  f.seek(0)
  for line in f:print('MEASURE',label,line.strip())
