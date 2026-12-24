"""Generate a self-contained, no-network UI demo from the real frontend."""
from pathlib import Path
root=Path(__file__).parent
web=root/"web"
html=(web/"index.html").read_text(encoding="utf-8")
css=(web/"style.css").read_text(encoding="utf-8")
js=(web/"app.js").read_text(encoding="utf-8")
a=js.index("async function api(");b=js.index("function elem(",a)
mock=r'''
const demoRows = [
 ["api.example.test","Example API",92,"healthy"],
 ["portal.example.test","Example portal",14,"warning"],
 ["vpn.example.test","Example VPN",-3,"expired"],
 ["internal.example.test","Example local CA",118,"untrusted"]
].map(([host,label,days,status],index)=>({id:"demo"+index,host,label,port:443,warn_days:30,paused:false,awaiting_refresh:false,result:{status,days,trusted:status==="healthy"||status==="warning",issuer:"CN=Synthetic Example CA",checked_at:new Date().toISOString(),expires_at:new Date(Date.now()+days*86400000).toISOString(),error:status==="untrusted"?"Simulated untrusted chain":null}}));
let demoCounter=4,eventCounter=0;
const demoRefresh=new Map();
const fingerprint=character=>character.repeat(64);
const event=(target,kind,previous_status,extra={})=>({id:"event"+(++eventCounter),target_id:target.id,host:target.host,label:target.label,port:target.port,kind,previous_status,checked_at:target.result.checked_at,status:target.result.status,alert:kind!=="certificate_changed"&&target.result.status!=="healthy",days:target.result.days,trusted:target.result.trusted,expires_at:target.result.expires_at,...extra});
const demoEvents=demoRows.map(target=>event(target,"first_check",null));
demoEvents.push(event(demoRows[1],"status_changed","healthy"));
demoEvents.push(event(demoRows[2],"status_changed","warning"));
demoEvents.push(event(demoRows[0],"certificate_changed","warning",{previous_fingerprint:fingerprint("1"),fingerprint:fingerprint("2"),previous_expires_at:new Date(Date.now()+2*86400000).toISOString(),previous_trusted:true}));
async function api(url, method="GET", body){
 if(method==="GET")return {targets:JSON.parse(JSON.stringify(demoRows)),events:JSON.parse(JSON.stringify(demoEvents)),interval:900,demo:true,version:"0.3.3"};
 if(method==="POST"&&url==="/api/targets"){
  const rawHost=typeof body.host==="string"?body.host.toLowerCase().trim():"";
  const host=rawHost.endsWith(".")?rawHost.slice(0,-1):rawHost;
  if(host.length>253||!host.endsWith(".test")||host.split(".").some(label=>!(/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))))throw Error("Offline demo: use a fictional .test hostname");
  if(demoRows.some(r=>r.host===host&&r.port===body.port))throw Error("Target already exists.");
  if(demoRows.length>=100)throw Error("Limit of 100 targets reached.");
  if(!Number.isInteger(body.port)||body.port<1||body.port>65535||!Number.isInteger(body.warn_days)||body.warn_days<1||body.warn_days>365||typeof body.label!=="string"||body.label.length>80||/[\u0000-\u001f\u007f-\u009f]/.test(body.label))throw Error("Invalid target configuration.");
  const item={id:"demo"+(++demoCounter),host,label:body.label,port:body.port,warn_days:body.warn_days,paused:false,awaiting_refresh:false,result:{status:body.warn_days>=60?"warning":"healthy",days:60,trusted:true,issuer:"CN=Synthetic Example CA",checked_at:new Date().toISOString(),expires_at:new Date(Date.now()+60*86400000).toISOString()}};
  demoRows.push(item);demoEvents.push(event(item,"first_check",null));while(demoEvents.length>500)demoEvents.shift();return item;
 }
 if(method==="POST"&&/^\/api\/targets\/demo[0-9]+\/(pause|resume)$/.test(url)){
  const entry=url.split("/"),target=demoRows.find(r=>r.id===entry[3]);if(!target)throw Error("Target not found.");
  target.paused=entry[4]==="pause";
  target.awaiting_refresh=!target.paused;
  const revision=(demoRefresh.get(target.id)||0)+1;demoRefresh.set(target.id,revision);
  if(!target.paused)setTimeout(()=>{
    if(demoRows.includes(target)&&!target.paused&&demoRefresh.get(target.id)===revision){
      target.result={...target.result,checked_at:new Date().toISOString()};
      target.awaiting_refresh=false;
    }
  },300);
  return {ok:true,paused:target.paused};
 }
 if(method==="DELETE"){const id=url.split("/").pop(),i=demoRows.findIndex(x=>x.id===id);if(i>=0){demoRows.splice(i,1);demoRefresh.delete(id);for(let n=demoEvents.length-1;n>=0;n--)if(demoEvents[n].target_id===id)demoEvents.splice(n,1);}}
 return {ok:true};
}
const exportLink=document.querySelector('[data-i="export"]');
exportLink.href="#";
function demoDownload(rows,filename){
 const csv=v=>{let s=String(v??"");if(/^[=+\-@＝＋－＠]/.test(s.trimStart())||/^[\u0000-\u001f\u007f-\u009f]/.test(s)||/^[\u0000-\u001f\u007f-\u009f]/.test(s.trimStart()))s="'"+s;return '"'+s.replaceAll('"','""')+'"'};
 const url=URL.createObjectURL(new Blob([rows.map(r=>r.map(csv).join(",")).join("\r\n")],{type:"text/csv"}));const link=document.createElement("a");link.href=url;link.download=filename;document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),2000);
}
exportLink.addEventListener("click",event=>{
 event.preventDefault();
 const rows=[["demo","label","host","port","status","days","expiry_utc","last_status"],...demoRows.map(r=>[true,r.label,r.host,r.port,r.paused?"paused":(r.awaiting_refresh?"pending":r.result.status),r.result.days,r.result.expires_at,r.result.status])];
 demoDownload(rows,"cybwatch-DEMO.csv");
});
const historyLink=document.querySelector('[data-i="historyExport"]');
historyLink.href="#";
historyLink.addEventListener("click",event=>{
 event.preventDefault();
 const fields=["checked_at","label","host","port","kind","alert","previous_status","status","days","trusted","expires_at","fingerprint","previous_fingerprint","previous_expires_at","previous_trusted"];
 demoDownload([["demo",...fields],...demoEvents.map(e=>[true,...fields.map(k=>e[k])])],"cybwatch-history-DEMO.csv");
});
const configLink=document.querySelector('[data-i="configExport"]');
configLink.href="#";
configLink.addEventListener("click",event=>{
 event.preventDefault();
 const targets=demoRows.map(({host,port,label,warn_days,paused})=>({host,port,label,warn_days,paused}));
 const url=URL.createObjectURL(new Blob([JSON.stringify({format:"cybwatch-targets",schema_version:1,demo:true,targets},null,2)],{type:"application/json"}));
 const link=document.createElement("a");link.href=url;link.download="cybwatch-targets-DEMO.json";document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),2000);
});
async function importConfig(){throw Error(tr("offlineImport"))}
'''
js=js[:a]+mock+js[b:]
html=html.replace('<link rel="stylesheet" href="/style.css">','<style>'+css+'</style>').replace('<script src="/app.js" defer></script>','').replace('name="cybwatch-offline-demo" content="false"','name="cybwatch-offline-demo" content="true"')
html=html.replace('<head>','<head><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; script-src \'unsafe-inline\'; style-src \'unsafe-inline\'; connect-src \'none\'; form-action \'none\'">')
html=html.replace('</body>','<script>'+js+'</script></body>')
(root/"demo.html").write_text(html,encoding="utf-8")
