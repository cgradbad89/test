// Caller must supply a fixed loopback-only listener and a separate typed fixture
// pipe. No configurable path, upstream address, or browser-supplied identity.
import assert from 'node:assert/strict';
import {schedule,origin,id} from './driver.mjs';
import {createHash} from 'node:crypto';
const sha=b=>createHash('sha256').update(b).digest('hex');
export function makeRelay({index,script,pins,exchange,guard,base}) {
  assert.equal(sha(index),pins.html);assert.equal(sha(script),pins.script);
  const {start,at,until}=base;
  assert([start,at,until].every(Number.isSafeInteger)&&start===at-600000&&until===at+90000);
  const html=index.toString('utf8');
  assert.equal(html.split('id="root"').length,2);
  let n=0,reads=0,busy=false,broken=false;
  return {
    async handle({peer,method,path,headers,body}){
      try{
        assert(!busy&&!broken);busy=true;
        assert.deepEqual(peer,['127.0.0.1',19665,'127.0.0.1']);
        const req=schedule[n++]; assert(req && method===req.method && path===req.path);
        const h=new Map();
        for(const [name,v] of headers){
          const k=name.toLowerCase();
          assert(/^(host|authorization|content-type|content-length|accept|accept-language|accept-encoding|cache-control|pragma|connection|origin|referer|user-agent|upgrade-insecure-requests|priority|sec-fetch-(site|mode|dest|user)|sec-ch-ua(-mobile|-platform)?)$/.test(k));
          assert(!h.has(k)&&/^[ -~]{1,1024}$/.test(v));h.set(k,v);
        }
        assert.equal(h.get('host'),'127.0.0.1:19665');
        if(h.has('origin'))assert.equal(h.get('origin'),origin);
        if(h.has('referer'))assert.equal(h.get('referer'),origin+'/runs');
        if(h.has('connection'))assert(/^(close|keep-alive)$/i.test(h.get('connection')));
        if(method==='POST'){
          assert.equal(h.get('origin'),origin);assert.equal(h.get('content-type'),'application/json');
          assert.equal(h.get('content-length'),String(body.length));
          assert(/^\{"action":"sync","requestId":"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}"\}$/.test(body.toString('utf8')));
        }else assert(!body.length&&!h.has('content-length')&&!h.has('content-type'));
        const api=req.type==='Fetch';
        assert.equal(h.get('authorization'),api?'Bearer synthetic':undefined);
        await guard('request',n-1);
        let bytes,mime;
        if(!api){
          mime=req.type==='Document'?'text/html':'text/javascript';
          bytes=mime==='text/html'?Buffer.from(html.replace('id="root"',`id="root" data-stage="${req.doc}" data-start="${start}" data-until="${until}"`)):script;
        }else{
          mime='application/json';
          const step=n===3?'idle':n===4?'command':['visible','reloadVisible','hold','mirror','reloadMirror','reloadWithdrawn'][reads++];
          const value=await exchange(step);
          if(step==='idle'||step==='command')assert.deepEqual(value,{state:step==='idle'?'idle':'completed'});
          else assert.deepEqual(value,req.status===404?null:{workoutId:id,revision:1,summary:{source:'Garmin',sport:'outdoor-running',
            startUtc:new Date(start).toISOString(),timerSeconds:479,elapsedSeconds:500,recordedDistanceM:1500}});
          bytes=Buffer.from(JSON.stringify(value));
        }
        assert(!broken);busy=false;
        return {status:req.status,body:bytes,headers:{'Content-Type':mime,'Cache-Control':'private, no-store',
          'Content-Security-Policy':"default-src 'none'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; worker-src 'none'"}};
      }catch(cause){broken=true;throw Error('rejected browser request',{cause})}
    },
    finish(){assert(!broken&&!busy&&n===16&&reads===6);broken=true}
  };
}
