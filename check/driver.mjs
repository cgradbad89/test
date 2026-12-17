// Inert library. Receives the reviewed unprivileged CDP pipe and a private guard,
// never opens a socket, starts a process, or selects a caller-supplied URL.
import assert from 'node:assert/strict';
import {setTimeout as sleep} from 'node:timers/promises';
export const origin='http://127.0.0.1:19665', id='a107bf24-dc2c-4e7c-8611-1a61651fbca5';
const route='/api/garmin/workouts', read=route+'/runs-pilot';
const expected=[['/runs','/runs.js',route,route,read],['/runs','/runs.js',read,read,read],
                ['/runs','/runs.js',read],['/runs','/runs.js',read]];
export const schedule=expected.flatMap((paths,i)=>paths.map((path,j)=>({
  doc:i,path,method:!i&&j===3?'POST':'GET',status:path===read&&(i>=2||i===1&&j===4)?404:200,
  type:['Document','Script'][j]??'Fetch'
})));
export function checkTrace(events) {
  const loaders=new Map(),ids=new Set();
  assert.equal(events.length,schedule.length);
  events.forEach((e,i)=>{
    const s=schedule[i];
    assert.deepEqual(e,{...s,id:e.id,loader:e.loader,noStore:true,cached:false});
    assert(typeof e.id==='string' && e.id && !ids.has(e.id));ids.add(e.id);
    assert(typeof e.loader==='string' && /^[a-f0-9]{32}$/i.test(e.loader));
    if(!loaders.has(s.doc))loaders.set(s.doc,e.loader);
    assert.equal(loaders.get(s.doc),e.loader);
  });
  assert.equal(new Set(loaders.values()).size,4);
}
const expr=`(()=>{const root=document.getElementById("root"),cards=[...document.querySelectorAll("article[data-workout-id]")];
return {href:location.href,nav:performance.getEntriesByType("navigation")[0].type,
 totals:document.querySelector("main")?.innerText.match(/\\d+ runs? · \\d+\\.\\d miles/)?.[0],
 history:root.dataset.history,reads:root.dataset.reads,held:root.dataset.held,released:root.dataset.released,
 cards:cards.map(c=>[c.dataset.workoutId,c.querySelector("time")?.dateTime,
 ...Array.from(c.querySelectorAll('span'),s=>s.textContent),c.querySelectorAll('a,button,input').length]),
 ready:[...document.querySelectorAll('button')].filter(e=>e.innerText==='Sync Now').length}})()`;
export async function exercise(page, guard, start) {
  const events=[],pending=new Map(),proof=[];
  let doc=0,fault=false;
  const before=performance.now();
  function live(){assert(!fault && performance.now()-before<40000)}
  function watch(kind,fn){page.on(kind,p=>{try{fn(p)}catch{fault=true}})}
  for(const event of ['Network.loadingFailed','Network.webSocketCreated','Network.requestServedFromCache',
                      'Runtime.exceptionThrown','Page.frameDetached'])watch(event,()=>{fault=true});
  watch('Network.requestWillBeSent',p=>{
    const s=schedule[events.length];
    assert(s&&s.doc===doc&&p.request.url===origin+s.path&&p.request.method===s.method&&p.type===s.type);
    assert(!p.redirectResponse && !pending.has(p.requestId) && !!p.request.hasPostData===(s.method==='POST'));
    const e={...s,id:p.requestId,loader:p.loaderId};
    pending.set(e.id,e);events.push(e);
  });
  watch('Network.responseReceived',p=>{
    const e=pending.get(p.requestId),r=p.response;
    assert(e && p.loaderId===e.loader&&r.status===e.status&&r.url===origin+e.path);
    assert(!r.fromDiskCache&&!r.fromPrefetchCache&&!r.fromServiceWorker);
    assert(Object.entries(r.headers).some(([k,v])=>k.toLowerCase()==='cache-control'&&v.includes('no-store')));
    Object.assign(e,{noStore:true,cached:false});pending.delete(p.requestId);
  });
  async function evaluate(expression){
    live();const x=await page.send('Runtime.evaluate',{expression,returnByValue:true});assert(!x.exceptionDetails);return x.result.value;
  }
  async function until(fn) {
    for(let i=0;i<90;i++){live(); const v=await evaluate(expr); if(v&&fn(v))return v; await sleep(25)}
    throw Error('unsettled page');
  }
  await page.send('Network.enable');
  await page.send('Network.setCacheDisabled',{cacheDisabled:true});
  await page.send('Network.setBypassServiceWorker',{bypass:true});
  await page.send('Page.enable'); await page.send('Runtime.enable');
  await guard('sealed',0);
  const url=origin+'/runs';
  assert(!(await page.send('Page.navigate',{url})).errorText);
  await until(v=>v.ready===1);
  await evaluate(`(()=>{const b=[...document.querySelectorAll("button")].find(b=>b.innerText==="Sync Now");b.click();b.click()})()`);
  const card=[id,new Date(start).toISOString(),'0.93 mi','Timer 7:59','Elapsed 8:20',0];
  async function sample(index,visible,mirror,count,requests){
    const view=await until(v=>!pending.size&&events.length===requests&&v.reads===String(count)&&v.cards.length===+visible&&
      v.totals===(mirror?'2 runs · 2.9 miles':'1 run · 2.0 miles')&&(index!==2||v.released==='true'));
    assert.equal(view.href,url);assert.equal(view.nav,doc?'reload':'navigate');
    assert.deepEqual(view.cards,visible?[card]:[]);
    if(index===2)assert(view.held==='true' && view.released==='true');
    const history=mirror?"historical-row,MEA-other-id":"historical-row"; assert.equal(view.history,history);
    const frame=(await page.send('Page.getFrameTree')).frameTree.frame;
    assert(frame.url===url && frame.loaderId===events.at(-1).loader);
    await guard('sample',index);
    proof.push({doc,history,loader:frame.loaderId,nav:view.nav,reads:count,cards:view.cards,totals:view.totals,held:index===2});
  }
  async function reload(){live();doc++;await page.send('Page.reload',{ignoreCache:true})}
  await sample(0,true,false,1,5);
  await reload();await sample(1,true,false,1,8);
  await evaluate("window.dispatchEvent(new Event('focus'))");
  await sample(2,false,true,3,10);
  await reload();await sample(3,false,true,1,13);
  await reload();await sample(4,false,false,1,16);
  await guard('finish',3);live();assert(!pending.size);checkTrace(events);
  return {proof,events};
}
