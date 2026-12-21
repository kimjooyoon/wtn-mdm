import socket,sqlite3,hashlib,http.client,json,os,plistlib,ssl,subprocess,sys,tempfile,time
from pathlib import Path
exe=Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as d:
 root=Path(d)
 d=str(root/'mdm')
 Path(d).mkdir(mode=0o700)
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
 crypto('genpkey -algorithm ED25519 -out agent.key')
 crypto('pkey -in agent.key -pubout -outform DER -out pub')
 ops=['observe','enroll','queue','rotate','push','revoke','audit','fleet','refresh_posture','invite','profile']
 perms=dict(public_key=Path('pub').read_bytes()[-32:].hex(),operations=ops,commands=['DeviceInformation','SecurityInfo','InstallProfile','RemoveProfile','InstallApplication'],expires=int(time.time())+600)
 Path('access.json').write_text(json.dumps(dict(organization='mdm.org',department='eng',agents={'test':perms})))
 def sign(**r):
  payload=json.dumps(dict(dict(agent='test',domain='wtn-mdm/v1',organization='mdm.org',department='eng',nonce=os.urandom(16).hex(),until=int(time.time())+60),**r))
  return sign_raw(payload)
 def sign_raw(payload):
  Path('input').write_text(payload)
  crypto('pkeyutl -sign -inkey agent.key -rawin -in input -out sig')
  return dict(payload=payload,signature=Path('sig').read_bytes().hex())
 def execute(data,ok=True):
  result=subprocess.run([exe,d],input=json.dumps(data),text=True,capture_output=True)
  assert result.returncode==int(not ok),(data.get('payload','')[:200],result.stderr)
  return json.loads(result.stdout if ok else result.stderr)
 def agent(op,ok=True,**params):
  return execute(sign(**dict(dict(op=op,pin=pin),**params)),ok)
 execute(dict(op='observe',pin=pin),False)
 challenge=sign(op='audit')
 ambiguous=sign_raw('{"op":"observe",'+challenge['payload'][1:])
 assert 'duplicate JSON field' in execute(ambiguous,False)['error']
 access=Path('access.json')
 original=access.read_text()
 access.write_text(original.replace('"agents": {','"agents": {"test": {},'))
 assert 'duplicate JSON field' in execute(challenge,False)['error']
 access.write_text(original)
 execute(challenge);execute(challenge,False)
 execute(dict(challenge,payload=challenge['payload']+' '),False)
 for invalid in [dict(organization='other'),dict(department='other'),dict(until=0),dict(until=int(time.time())+120),dict(agent='other')]:
  agent('audit',False,**invalid)
 with sqlite3.connect('mdm.db') as db:
  db.execute('BEGIN IMMEDIATE')
  deadline=int(time.time())+2
  pending=sign(op='audit',until=deadline)
  with subprocess.Popen([exe,d],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) as child:
   child.stdin.write(json.dumps(pending))
   child.stdin.close()
   time.sleep(max(0,deadline-time.time()+0.05))
   assert child.poll() is None
   db.commit()
   assert child.wait(timeout=5)==1
   nonce=json.loads(pending['payload'])['nonce']
   assert db.execute('SELECT count(*) FROM nonces WHERE nonce=?',(nonce,)).fetchone()==(0,)
 db.close()
 topic='com.apple.mgmt.External.test'
 def enroll(ok=True):
  return agent('enroll',ok,topic=topic,udid='mac',origin='https://pkg.example.org',expires=int(time.time())+300)
 enroll();enroll(False)
 assert set(agent('observe')['_links'])=={'observe','revoke'}
 server=subprocess.Popen([exe,d,'serve','127.0.0.1:0','agent.sock'],stdout=subprocess.PIPE,text=True)
 try:
  port=int(json.loads(server.stdout.readline())['address'].split(':')[1])
  def rpc(request,legacy=False):
   with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as c:
    c.settimeout(5)
    c.connect('agent.sock')
    data=json.dumps(request).encode()
    if legacy:
     c.sendall(data);c.shutdown(socket.SHUT_WR)
    else:
     c.sendall(len(data).to_bytes(4,'big')+data)
    return json.load(c.makefile('rb'))
  auth=rpc(dict(op='discover'),legacy=True)['auth']
  assert auth['preferred_socket']['connection_io_seconds']==5
  assert auth['preferred_socket']['max_bytes']==1048576
  assert rpc(dict(op='discover'))['auth']==auth
  request=sign(op='observe',pin=pin)
  assert rpc(sign_raw('{"pin":"ignored",'+request['payload'][1:]))['error']=='request_denied'
  from concurrent.futures import ThreadPoolExecutor
  with ThreadPoolExecutor(8) as pool:
   replies=list(pool.map(rpc,[request]*8))
  assert sum(r.get('phase')=='enrolled' for r in replies)==1
  assert 'error' in rpc(request) and 'error' in rpc(dict(op='observe',pin=pin))
  batch=auth['preferred_socket']['batch']
  def frame(request):
   data=json.dumps(request).encode()
   return len(data).to_bytes(4,'big')+data
  with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as c:
   c.settimeout(5)
   c.connect('agent.sock')
   with c.makefile('rb') as stream:
    c.sendall(bytes.fromhex(batch['prefix_hex']['send_one_read_one'])+bytes([8]))
    fresh=sign(op='observe',pin=pin)
    c.sendall(frame(fresh)+frame(fresh))
    assert json.loads(stream.readline())['phase']=='enrolled'
    assert json.loads(stream.readline())['error']=='request_denied'
    pending=sign(op='observe',pin=pin)
    access.write_text(json.dumps(dict(organization='mdm.org',department='eng',agents={})))
    c.sendall(frame(pending))
    assert json.loads(stream.readline())['error']=='request_denied'
    access.write_text(original)
    c.sendall(frame(pending))
    assert json.loads(stream.readline())['phase']=='enrolled'
    pending=sign(op='observe',pin=pin)
    os.chmod('.',0o755)
    try:
     c.sendall(frame(pending))
     assert json.loads(stream.readline())['error']=='request_denied'
    finally:
     os.chmod('.',0o700)
    c.sendall(frame(pending)+frame(sign(op='observe',pin=pin,until=int(time.time())-1))+frame(dict(op='discover')))
    assert json.loads(stream.readline())['phase']=='enrolled'
    assert json.loads(stream.readline())['error']=='request_denied'
    assert json.loads(stream.readline())['auth']==auth
    assert stream.readline()==b''
  with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as c:
   c.settimeout(5)
   c.connect('agent.sock')
   with c.makefile('rb') as stream:
    c.sendall(bytes.fromhex(batch['prefix_hex']['send_one_read_one'])+bytes([2])+frame(sign(op='observe',pin=pin)))
    assert json.loads(stream.readline())['phase']=='enrolled'
    assert rpc(sign(op='observe',pin=pin))['phase']=='enrolled'
    pending=sign(op='observe',pin=pin)
    stamp=access.stat()
    restricted=original.replace('"observe"','"blocked"')
    assert len(restricted)==len(original) and restricted!=original
    access.write_text(restricted)
    os.utime(access,ns=(stamp.st_atime_ns,stamp.st_mtime_ns))
    c.sendall(frame(pending))
    assert json.loads(stream.readline())['error']=='request_denied'
    assert stream.readline()==b''
  assert rpc(pending)['error']=='request_denied'
  access.write_text(original)
  assert rpc(pending)['phase']=='enrolled'
  assert rpc(pending)['error']=='request_denied'
  access.write_text(original.replace('"agents": {','"agents": {}, "agents": {'))
  pending=sign(op='observe',pin=pin)
  assert rpc(pending)['error']=='request_denied'
  access.write_text(original)
  assert rpc(pending)['phase']=='enrolled'
  assert rpc(fresh)['error']=='request_denied'
  with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as c:
   c.settimeout(5)
   c.connect('agent.sock')
   n=batch['max_requests']
   query=frame(dict(op='discover',pad='x'*32000))
   c.sendall(bytes.fromhex(batch['prefix_hex']['send_all_then_read'])+bytes([n])+query*n)
   with c.makefile('rb') as stream:
    for _ in range(n):assert json.loads(stream.readline())['auth']==auth
    assert stream.readline()==b''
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
  config=json.loads(Path('access.json').read_text())
  config['agents']['test']['operations']=['observe','queue']
  config['agents']['test']['commands']=['DeviceInformation']
  Path('access.json').write_text(json.dumps(config))
  assert set(agent('observe')['_links'])=={'observe','DeviceInformation'}
  agent('queue',False,request='SecurityInfo')
  agent('revoke',False)
  config['agents']['test']=perms
  Path('access.json').write_text(json.dumps(config))
  for command in ['DeviceLock','EraseDevice','Unrecognized']:
   agent('queue',False,request=command)
  agent('queue',False,request='InstallApplication',manifest='https://other.example.org/a')
  assert not send(Status='Idle')
  actions=agent('observe')['_links']
  assert 'push' not in actions and actions['InstallApplication']['required']==['manifest']
  job=agent(**actions['DeviceInformation'])
  assert job['_links']['push']['pin']==pin
  assert not agent('queue',request='DeviceInformation')['changed']
  assert 'secret' not in json.dumps(agent('observe'))
  assert agent('push')['status']=='scheduled'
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
   current=send(Status='Acknowledged',CommandUUID=current['CommandUUID'],SecurityInfo={'FDE_Enabled':True,'SystemIntegrityProtectionEnabled':True,'FirewallSettings':{'FirewallEnabled':True}})
  assert not current and len(agent('observe')['results'])==5
  assert agent('observe')['posture_until']>int(time.time())
  if 'WTN_INTEGRATION' in os.environ:
   checker=Path(os.environ['WTN_INTEGRATION']).resolve()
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
  with sqlite3.connect('mdm.db') as db:
   db.execute("CREATE TRIGGER fail_insert BEFORE INSERT ON devices BEGIN SELECT RAISE(ABORT,'injected'); END")
  agent('rotate',False,next_pin=nxt,expires=expiry)
  assert agent('observe')['phase']=='active'
  with sqlite3.connect('mdm.db') as db:
   assert db.execute("SELECT count(*) FROM devices WHERE pin=?",(nxt,)).fetchone()[0]==0
   db.execute("DROP TRIGGER fail_insert")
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
  snapshot=agent('fleet',pins=[revoked,pin])
  assert snapshot['_links']['refresh']==dict(op='refresh_posture',pins=[pin])
  assert agent(**snapshot['_links']['refresh'])['changed']==1
  assert agent(**snapshot['_links']['refresh'])['changed']==0
  cmd=send(client='renewed',Status='Idle')
  assert cmd['Command']['RequestType']=='SecurityInfo'
  assert not send(client='renewed',Status='Acknowledged',CommandUUID=cmd['CommandUUID'],SecurityInfo={'FDE_Enabled':True,'SystemIntegrityProtectionEnabled':True,'FirewallSettings':{'FirewallEnabled':True}})
  current=agent('fleet',pins=[pin])
  assert current['rows'][0][0]=='current' and 'refresh' not in current['_links']
  invite=agent('invite',topic=topic,origin='https://pkg.example.org',scep='https://ca.example.org/scep',challenge='fixture',udid='mac2',expires=int(time.time())+600)
  cn=invite['subject']
  assert plistlib.loads(invite['mobileconfig'].encode())['PayloadContent'][0]['PayloadContent']['Subject']==[[['CN',cn]]]
  for name in ['auto','duplicate']:
   crypto(f'req -newkey rsa:2048 -nodes -keyout {name}.key -out {name}.csr -subj /CN={cn}')
   crypto(f'x509 -req -in {name}.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out {name}.pem -days 1 -extfile ext')
   send(True,False,client=name,udid='bad',**auth)
   send(True,name=='auto',client=name,udid='mac2',**auth)
  pin=fingerprint('auto')
  assert agent('observe')['phase']=='authenticated'
  agent('revoke')
  events=agent('audit')['rows']
  assert len(events)>64 and all('secret' not in str(row) for row in events)
  print(json.dumps(dict(invite=True,signed=True,fleet=True,mtls=True,rotation=True,commands=5,revoked=True,apns_live=False,physical_mac=False)))
 finally:
  server.terminate();server.wait(timeout=5)
