import json,os,socket,ssl,subprocess,tempfile
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import RequestReceived,DataReceived,StreamEnded
with tempfile.TemporaryDirectory() as d:
 def crypto(s):
  subprocess.run(['openssl',*s.split()],cwd=d,umask=0o077,check=True,stderr=subprocess.DEVNULL)
 crypto('req -x509 -newkey rsa:2048 -nodes -subj /CN=root -keyout ca.key -out ca.pem -days 1 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign')
 for name in ('server','apns'):
  crypto(f'req -newkey rsa:2048 -nodes -keyout {name}.key -out {name}.csr -subj /CN={name}')
  with open(d+'/ext','w') as f:f.write('basicConstraints=CA:FALSE\nsubjectAltName=IP:127.0.0.1\nextendedKeyUsage='+('serverAuth' if name=='server' else 'clientAuth')+'\n')
  crypto(f'x509 -req -in {name}.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out {name}.pem -days 1 -extfile ext')
 ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
 ctx.load_cert_chain(d+'/server.pem',d+'/server.key')
 ctx.load_verify_locations(d+'/ca.pem')
 ctx.verify_mode=ssl.CERT_REQUIRED
 ctx.set_alpn_protocols(['h2'])
 with socket.socket() as server:
  server.bind(('127.0.0.1',0));server.listen();server.settimeout(20)
  p=subprocess.Popen(['cargo','test','--locked','--','--ignored','--exact','transport::pooled_h2'],env=dict(os.environ,WTN_FIXTURE=d,WTN_LOOPBACK='127.0.0.1:'+str(server.getsockname()[1])))
  try:
   with ctx.wrap_socket(server.accept()[0],server_side=True) as c:
    c.settimeout(12)
    assert c.selected_alpn_protocol()=='h2'
    h=H2Connection(config=H2Configuration(client_side=False,header_encoding='utf-8'))
    h.initiate_connection();c.sendall(h.data_to_send())
    done=0
    while done<2:
     buf=c.recv(65536)
     assert buf
     for e in h.receive_data(buf):
      if isinstance(e,RequestReceived):
       headers=dict(e.headers)
       assert headers['apns-push-type']=='mdm' and headers['apns-topic']=='com.apple.mgmt.test'
       assert headers[':path']==f'/3/device/{done+1:064x}'
       data=b''
      if isinstance(e,DataReceived):data+=e.data
      if isinstance(e,StreamEnded):
       done+=1
       assert json.loads(data)==dict(mdm=f'fixture{done}')
       h.send_headers(e.stream_id,[(':status','200')],end_stream=True)
     c.sendall(h.data_to_send())
    assert p.wait(timeout=12)==0
    print(json.dumps(dict(streams=done,tls_connections=1,live=False)))
  finally:
   if p.poll() is None:p.kill();p.wait()
