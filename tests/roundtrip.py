import hashlib,http.client,json,os,plistlib,ssl,subprocess,sys,tempfile,time
from pathlib import Path
exe=Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as d:
 os.chdir(d)
 os.chmod('.',0o700)
 def crypto(args):
  subprocess.run(['openssl',*args.split()],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 crypto('req -x509 -newkey rsa:2048 -nodes -subj /CN=root -keyout ca.key -out ca.pem -days 1 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -addext subjectKeyIdentifier=hash')
 for name in ('server','device','unknown','renewed'):
  Path('ext').write_text('authorityKeyIdentifier=keyid:always\nsubjectKeyIdentifier=hash\nbasicConstraints=CA:FALSE\nsubjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage='+('serverAuth' if name=='server' else 'clientAuth')+'\n')
  crypto(f'req -newkey rsa:2048 -nodes -keyout {name}.key -out {name}.csr -subj /CN={name}')
  crypto(f'x509 -req -in {name}.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out {name}.pem -days 1 -extfile ext')
 pin=hashlib.sha256(ssl.PEM_cert_to_DER_cert(Path('device.pem').read_text())).hexdigest()
 def agent(op,ok=True,**params):
  result=subprocess.run([exe,d],input=json.dumps(dict(op=op,pin=pin,**params)),text=True,capture_output=True)
  assert result.returncode==int(not ok),(op,result.stderr)
  return json.loads(result.stdout if ok else result.stderr)
 topic='com.apple.mgmt.External.test'
 def enroll(ok=True):
  return agent('enroll',ok,topic=topic,udid='mac',origin='https://pkg.example.org',expires=int(time.time())+300)
 enroll();enroll(False)
 assert set(agent('observe')['_links'])=={'observe','revoke'}
 server=subprocess.Popen([exe,d,'serve','127.0.0.1:0'],stdout=subprocess.PIPE,text=True)
 try:
  port=int(json.loads(server.stdout.readline())['address'].split(':')[1])
  def send(check=False,ok=True,client='device',udid='mac',**fields):
   ctx=ssl.create_default_context(cafile='ca.pem')
   ctx.verify_flags |= ssl.VERIFY_X509_STRICT
   ctx.load_cert_chain(client+'.pem',client+'.key')
   c=http.client.HTTPSConnection('127.0.0.1',port,context=ctx,timeout=5)
   c.request('PUT','/checkin' if check else '/mdm',plistlib.dumps(dict(UDID=udid,**fields)))
   r=c.getresponse();body=r.read();c.close()
   assert r.status==(200 if ok else 403),(fields,r.status)
   return plistlib.loads(body) if body else None
  auth=dict(MessageType='Authenticate',Topic=topic)
  send(True,False,client='unknown',**auth)
  send(True,False,udid='wrong',**auth)
  send(True,**auth)
  send(True,MessageType='TokenUpdate',Topic=topic,Token=b'12345',PushMagic='secret')
  assert agent('observe')['phase']=='active'
  for command in ['DeviceLock','EraseDevice','Unrecognized']:
   agent('queue',False,request=command)
  agent('queue',False,request='InstallApplication',manifest='https://other.example.org/a')
  assert not send(Status='Idle')
  actions=agent('observe')['_links']
  assert 'push' not in actions and actions['InstallApplication']['required']==['manifest']
  job=json.loads(subprocess.check_output([exe,d],input=json.dumps(actions['DeviceInformation']),text=True))
  assert job['_links']['push']['pin']==pin
  assert not agent('queue',request='DeviceInformation')['changed']
  assert 'secret' not in json.dumps(agent('observe'))
  agent('push',False)
  first=send(Status='Idle')
  assert first['CommandUUID']==job['uuid']
  send(False,False,Status='Acknowledged',CommandUUID='other')
  assert send(Status='NotNow',CommandUUID=job['uuid']) is None
  assert send(Status='Idle')==first
  profile=plistlib.dumps(dict(PayloadType='Configuration',PayloadVersion=1,PayloadIdentifier='io.wtn.test',PayloadContent=[dict(PayloadType='com.apple.vpn.managed')])).decode()
  for request,params in [('InstallProfile',dict(profile=profile)),('RemoveProfile',dict(identifier='io.wtn.test')),('InstallApplication',dict(manifest='https://pkg.example.org/a')),('SecurityInfo',{})]:
   agent('queue',request=request,**params)
  receipt=dict(Status='Acknowledged',CommandUUID=job['uuid'],QueryResponses={'OSVersion':'15'})
  current=send(**receipt)
  assert not send(**receipt)
  for expected in ('InstallProfile','RemoveProfile','InstallApplication','SecurityInfo'):
   assert current['Command']['RequestType']==expected
   current=send(Status='Acknowledged',CommandUUID=current['CommandUUID'],SecurityInfo={'FDE_Enabled':True})
  assert not current and len(agent('observe')['results'])==5
  assert agent('observe')['posture_until']>int(time.time())
  if 'WTN_INTEGRATION' in os.environ:
   checker=Path(os.environ['WTN_INTEGRATION']).resolve()
   root=Path(d)/'controller'
   root.mkdir(mode=0o700)
   (root/'mdm').mkdir(mode=0o700)
   (root/'mdm'/pin).write_bytes(Path(pin).read_bytes())
   (root/'mdm'/pin).chmod(0o600)
   who='a'*64
   binding=root/'bindings.json'
   binding.write_text(json.dumps(dict(organization='mdm.org',devices={who:dict(device_id=pin,user_id='agent',department='eng')})))
   binding.chmod(0o600)
   def probe(allow):
    t=int(time.time())
    desired=dict(organization='mdm.org',revision=1,issued_at=t,expires_at=t+60,reason='test',attempt_limit=2,grants=[dict(device=who,department='eng',local='10.0.0.2',remote='10.0.0.1',endpoint='192.0.2.1:443',peer_sha256='b'*64,tcp=[443],udp=[])])
    p=subprocess.run([checker,'control',root],input=json.dumps(dict(op='plan',desired=desired)),text=True,capture_output=True)
    assert p.returncode==int(not allow),p.stderr
   probe(True)
  send(True,MessageType='CheckOut',Topic=topic)
  if 'WTN_INTEGRATION' in os.environ:
   (root/'mdm'/pin).write_bytes(Path(pin).read_bytes())
   probe(False)
  send(False,False,Status='Idle')
  enroll(False)
  assert agent('observe')['phase']=='revoked' and set(agent('observe')['_links'])=={'observe'}
  def fingerprint(name):
   return hashlib.sha256(ssl.PEM_cert_to_DER_cert(Path(name+'.pem').read_text())).hexdigest()
  revoked=pin
  pin=fingerprint('unknown')
  enroll()
  send(True,client='unknown',**auth)
  send(True,client='unknown',MessageType='TokenUpdate',Topic=topic,Token=b'678',PushMagic='secret')
  agent('queue',request='DeviceInformation')
  expiry=int(time.time())+300
  for invalid in (pin,revoked,'../other'):
   agent('rotate',False,next_pin=invalid,expires=expiry)
  nxt=fingerprint('renewed')
  agent('rotate',False,next_pin=nxt,expires=0)
  assert agent('observe')['phase']=='active'
  agent('rotate',next_pin=nxt,expires=expiry)
  send(False,False,client='unknown',Status='Idle')
  assert agent('observe')['phase']=='revoked' and set(agent('observe')['_links'])=={'observe'}
  pin=nxt
  assert agent('observe')['phase']=='enrolled'
  send(False,False,client='renewed',Status='Idle')
  send(True,client='renewed',**auth)
  send(True,client='renewed',MessageType='TokenUpdate',Topic=topic,Token=b'987',PushMagic='fresh')
  assert not send(client='renewed',Status='Idle')
  assert agent('observe')['posture_until']==0
  print(json.dumps(dict(mtls=True,rotation=True,commands=5,revoked=True,apns_live=False,physical_mac=False)))
 finally:
  server.terminate();server.wait(timeout=5)
