"""Local, read-only lab web service, Python standard library only."""
import argparse, json, mimetypes
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlsplit, parse_qs
from pathlib import Path
from lab_model import ROOT, LABS, FILES, inspect, affinity, capacity

class Handler(BaseHTTPRequestHandler):
    def send(self,data,content,code=200,download=None):
        self.send_response(code);self.send_header('Content-Type',content);self.send_header('Content-Length',str(len(data)))
        self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        if download:self.send_header('Content-Disposition',f'attachment; filename="{download}"')
        self.end_headers()
        if self.command!='HEAD':self.wfile.write(data)
    def js(self,obj,code=200):self.send(json.dumps(obj).encode(),'application/json; charset=utf-8',code)
    def do_GET(self):
        req=urlsplit(self.path);path=req.path;q=parse_qs(req.query)
        try:
            if path=='/healthz':return self.js({'status':'ok'})
            if path=='/api/labs':return self.js(LABS)
            if path.startswith('/api/capture/'):
                n=int(path.rsplit('/',1)[-1])
                if n not in FILES:return self.js({'error':'No such capture'},404)
                return self.js(inspect(n))
            if path=='/api/affinity':
                return self.js(affinity(int(q.get('pool',['2'])[0]),q.get('context',['1'])[0]=='1'))
            if path=='/api/capacity':
                keys={'rate','frame','overhead','offered','egress','burst','tool_rate','target','tools','source','mirror','broker','sensor'}
                return self.js(capacity(**{k:float(v[0]) for k,v in q.items() if k in keys}))
            if path.startswith('/captures/'):
                name=path.rsplit('/',1)[-1]
                if path==f'/captures/{name}' and name in FILES.values():
                    return self.send((ROOT/'captures'/name).read_bytes(),'application/vnd.tcpdump.pcap',download=name)
                return self.js({'error':'No such capture'},404)
            static={'/':'index.html','/app.js':'app.js','/style.css':'style.css'}
            if path in static:
                f=ROOT/'ui'/static[path]
                return self.send(f.read_bytes(),mimetypes.guess_type(f)[0] or 'application/octet-stream')
            self.js({'error':'Not found'},404)
        except (ValueError,KeyError,OverflowError) as e:self.js({'error':str(e)},400)
    do_HEAD=do_GET

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--host',default='127.0.0.1');p.add_argument('--port',type=int,default=8080);a=p.parse_args()
    print(f'Network monitoring labs at http://{a.host}:{a.port}',flush=True)
    ThreadingHTTPServer((a.host,a.port),Handler).serve_forever()
