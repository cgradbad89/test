// Synthetic relay only. Descriptors 3/4 are the private DevTools pipe.
// 5/6 speak only fixed checkpoint labels to a separate supervisor.
import {createServer} from 'node:http';
import {createReadStream,readFileSync,writeSync} from 'node:fs';
import {EventEmitter,once} from 'node:events';
import assert from 'node:assert/strict';
// fd 7 receives the three sealed page inputs once, only after blank authorization.
const events=new EventEmitter(), pending=new Map();
let serial=0, session, broken=false, checkpoint, n=0;
const stop=()=>process.exit(1);
process.on('uncaughtException',stop);
process.on('unhandledRejection',stop);
function send(method,params={},sessionId) {
  assert(!broken&&pending.size<4);
  return new Promise((ok,fail)=>{
    const id=++serial;
    pending.set(id,{ok,fail,sessionId});
    const buf=Buffer.from(JSON.stringify({id,method,params,sessionId})+'\0');
    assert.equal(writeSync(3,buf),buf.length);
  });
}
function consume(fd,separator,limit,receive) {
  const stream=createReadStream(null,{fd,encoding:'utf8'});
  let tail='';
  stream.on('data',part=>{
    const frames=(tail+part).split(separator); tail=frames.pop();
    assert(tail.length<=limit);
    for(const frame of frames){assert(frame&&frame.length<=limit);receive(frame)}
  }).on('end',stop).on('error',stop);
}
consume(4,'\0',1048576,line=>{
  const p=JSON.parse(line);
  if(p.id!==undefined){
    const x=pending.get(p.id); assert(x&&x.sessionId===p.sessionId&&!p.error);
    pending.delete(p.id);x.ok(p.result);
  }else if(p.sessionId===session&&session)events.emit(p.method,p.params);
});
consume(6,'\n',24,line=>{assert(checkpoint&&line==='ok');const x=checkpoint;checkpoint=null;x()});
async function guard(kind,index){
  assert(!checkpoint&&!broken);
  await new Promise(ok=>{
    checkpoint=ok;
    const line=kind+':'+index+'\n';assert.equal(writeSync(5,line),line.length);
  });
}
async function verifyVersion(){
  const {product}=await send('Browser.getVersion');
  assert(['Chrome/159.0.8154.107','HeadlessChrome/159.0.8154.107'].includes(product));
}
await guard('observer',0);
await verifyVersion();
await guard('version',0);
const pages=async()=>(await send('Target.getTargets')).targetInfos.filter(t=>t.type==='page');
const targets=await pages();assert.equal(targets.length,1);assert.equal(targets[0].url,'about:blank');
session=(await send('Target.attachToTarget',{targetId:targets[0].targetId,flatten:true})).sessionId;

assert(typeof session==='string'&&session.length>0);
const blank=await send('Runtime.evaluate',{expression:'location.href==="about:blank" && document.documentElement.childElementCount===2 && !document.body.childElementCount',returnByValue:true},session);
assert(!blank.exceptionDetails && blank.result.value===true && pending.size===0);
await guard('blank',0);
// This is the first read of the actual page inputs and the first fixture import.
const payload=readFileSync(7);
let offset=0;
function take(size) {
  const part=payload.subarray(offset,offset+size);
  assert.equal(part.length,size);offset+=size;return part;
}
const index=take(194),script=take(286508),pins=JSON.parse(take(152).toString('utf8'));
assert.equal(offset,payload.length);
const {exercise,id}=await import('./driver.mjs');
const {makeRelay}=await import('./relay.mjs');
await guard('inputs',0);
// The public fixture replays the previously verified responses only.
// No application credentials, SDK, real issuer, storage or upstream address.
const sequence=['idle','command','visible','reloadVisible','hold','mirror','reloadMirror','reloadWithdrawn'];
const at=Math.floor(Date.now()/1000)*1000,start=at-600000;
let state='idle',receipt,commands=0;
async function exchange(key){
  assert(key===sequence[n++]);
  if(key==='idle')return {state};
  if(key==='command'){
    assert(state==='idle'&&!receipt&&!commands++);
    state='published';
    receipt=Object.freeze({workoutId:id,revision:1,summary:Object.freeze({source:'Garmin',sport:'outdoor-running',
      startUtc:new Date(start).toISOString(),timerSeconds:479,elapsedSeconds:500,recordedDistanceM:1500})});
    return {state:'completed'};
  }
  assert(receipt&&state==='published');
  if(key==='reloadWithdrawn'){state='withdrawn';return null}
  if(key==='mirror'||key==='reloadMirror')return null;
  return receipt;
}
const relay=makeRelay({index,script,pins,guard,exchange,base:{at,start,until:at+90000}});
const server=createServer({maxHeaderSize:8192,requestTimeout:5000,headersTimeout:5000},async(req,res)=>{
 try{
  assert(req.httpVersion==='1.1'&&req.rawHeaders.length<=64&&!broken);
  const body=[];let len=0;for await(const part of req){len+=part.length;assert(len<=128);body.push(part)}
  const headers=[];for(let i=0;i<req.rawHeaders.length;i+=2)headers.push(req.rawHeaders.slice(i,i+2));
  const {socket:s}=req;
  const reply=await relay.handle({method:req.method,path:req.url,headers,body:Buffer.concat(body),
     peer:[s.localAddress,s.localPort,s.remoteAddress]});
  res.writeHead(reply.status,reply.headers);res.end(reply.body);
 }catch{broken=true;stop()}
});
for(const kind of ['connect','upgrade','checkContinue','checkExpectation','clientError','error'])server.on(kind,stop);
server.listen(19665,'127.0.0.1');await once(server,'listening');
await guard('bound',0);
const proof=await exercise({on:(k,cb)=>events.on(k,cb),send:(k,p)=>send(k,p,session)},guard,start);
assert((await pages()).length===1&&proof.proof.length===5&&n===8&&commands===1&&state==='withdrawn'&&receipt.workoutId===id);
await verifyVersion();
relay.finish();assert(!broken&&!pending.size&&!checkpoint);
server.close();server.closeAllConnections();
writeSync(5,'done\n');process.exit(0);
