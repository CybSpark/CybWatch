"use strict";
const $ = id => document.getElementById(id);
const token = document.querySelector('meta[name="cybwatch-token"]').content;
const en={overview:"Overview",local:"Local workspace",private:"Your targets stay on this machine.",notifications:"Notifications",live:"Local monitor",secure:"CERTIFICATE INTELLIGENCE",title:"Stay ahead of expiry.",intro:"Monitor certificate validity and trust in one local dashboard.",checkAll:"Check all",total:"Total targets",tracked:"Endpoints tracked",healthy:"Healthy",verified:"Valid and trusted",warning:"Expiring soon",threshold:"Within alert threshold",issues:"Needs attention",issuesSub:"Expiry, trust or connection",targets:"Monitored endpoints",export:"↓ Export CSV",host:"Hostname / IP",port:"Port",label:"Label",days:"Warn (days)",add:"+ Add target",all:"All statuses",pending:"Pending",endpoint:"Endpoint",status:"Status",remaining:"Days left",expiry:"Expiry UTC",trust:"Trust",actions:"Actions",empty:"No endpoints yet",emptySub:"Add a hostname to begin checking its TLS certificate.",principle:"Inspect, don't bypass.",principleSub:"CybWatch separates certificate expiry from chain and hostname verification. An untrusted certificate is never marked healthy.",footer:"Read-only TLS checks. No telemetry.",expired:"Expired",untrusted:"Untrusted",not_yet_valid:"Not yet valid",unreachable:"Unreachable",yes:"Verified",no:"Not verified",check:"Check",remove:"Remove",search:"Search endpoints",noMatch:"No matching endpoints",confirm:"Remove this target from local monitoring?",queued:"Check queued. Results will refresh automatically.",added:"Target added. Inspecting certificate…",removed:"Target removed.",updated:"Auto-check every",seconds:"s · last refreshed",notificationOn:"Browser notifications enabled for this open dashboard.",notificationOff:"Browser notification permission unavailable or denied.",notifyTitle:"Certificate needs attention",requestError:"Request failed"};
const ru={overview:"Обзор",local:"Локальный режим",private:"Адреса остаются на вашем компьютере.",notifications:"Уведомления",live:"Локальный монитор",secure:"КОНТРОЛЬ СЕРТИФИКАТОВ",title:"Контролируйте сроки заранее.",intro:"Сроки и доверие TLS-сертификатов в одном локальном интерфейсе.",checkAll:"Проверить все",total:"Всего адресов",tracked:"На мониторинге",healthy:"В норме",verified:"Действительны и доверены",warning:"Скоро истекают",threshold:"В пределах порога",issues:"Требуют внимания",issuesSub:"Срок, доверие или связь",targets:"Наблюдаемые адреса",export:"↓ Скачать CSV",host:"Домен / IP",port:"Порт",label:"Название",days:"Порог (дни)",add:"+ Добавить",all:"Все статусы",pending:"Ожидает",endpoint:"Адрес",status:"Статус",remaining:"Осталось дней",expiry:"Истекает (UTC)",trust:"Доверие",actions:"Действия",empty:"Пока нет адресов",emptySub:"Добавьте домен для проверки TLS-сертификата.",principle:"Проверка без обхода.",principleSub:"Срок действия оценивается отдельно от доверия цепочке и проверки имени. Недоверенный сертификат никогда не помечается как исправный.",footer:"Только проверка TLS. Без телеметрии.",expired:"Истёк",untrusted:"Не доверен",not_yet_valid:"Ещё не действует",unreachable:"Недоступен",yes:"Проверено",no:"Не проверено",check:"Проверить",remove:"Удалить",search:"Поиск адресов",noMatch:"Нет совпадений",confirm:"Удалить адрес из локального мониторинга?",queued:"Проверка запущена. Результаты обновятся автоматически.",added:"Адрес добавлен. Проверяем сертификат…",removed:"Адрес удалён.",updated:"Автопроверка каждые",seconds:"с · обновлено",notificationOn:"Уведомления включены для открытой панели.",notificationOff:"Уведомления недоступны или запрещены браузером.",notifyTitle:"Требуется внимание",requestError:"Ошибка запроса"};
let language="en";try{language=localStorage.getItem("cybwatch-language")==="ru"?"ru":"en"}catch{}
en.demoBanner="DEMO · Simulated results only. No TLS connections are made.";
ru.demoBanner="ДЕМО · Только синтетические данные. TLS-соединения не выполняются.";
let targets=[], lastStatuses=new Map(), ready=false, notifications=false, interval=900, lastSync=null;
const tr=k=>(language==="ru"?ru:en)[k]||k;
const issue=s=>!["healthy","warning","pending"].includes(s);
const status=t=>t.result?.status||"pending";
function translate(){document.documentElement.lang=language;document.querySelectorAll("[data-i]").forEach(el=>{el.textContent=tr(el.dataset.i)});$("lang").textContent=language==="en"?"RU":"EN";$("search").placeholder=tr("search");render()}
function notifyText(s,error=false){$("message").textContent=s;$("message").classList.toggle("error",error)}
async function api(url, method="GET", body){let r=await fetch(url,{method,headers:{"X-CybWatch-Token":token,"Content-Type":"application/json"},body:body===undefined?undefined:JSON.stringify(body)});let j=await r.json();if(!r.ok)throw Error(j.error||tr("requestError"));return j}
function elem(tag,text,cls){let n=document.createElement(tag);if(text!==undefined)n.textContent=text;if(cls)n.className=cls;return n}
function td(trNode,text){const n=elem("td",text);trNode.append(n);return n}
function date(value){return value?new Date(value).toISOString().slice(0,10):"—"}
function render(){
  const counter={healthy:0,warning:0,issues:0};
  for(const t of targets){const s=status(t);if(s==="healthy")counter.healthy++;else if(s==="warning")counter.warning++;else if(issue(s))counter.issues++}
  $("total").textContent=targets.length;for(const k of Object.keys(counter))$(k).textContent=counter[k];
  $("sync").textContent=lastSync?tr("updated")+" "+interval+" "+tr("seconds")+" "+lastSync.toLocaleTimeString():"";
  const f=$("filter").value,q=$("search").value.toLowerCase().trim();
  const shown=targets.filter(t=>(f==="all"||(f==="issues"?issue(status(t)):status(t)===f))&&(!q||[t.host,t.label].some(v=>v.toLowerCase().includes(q))));
  const rows=$("rows");rows.replaceChildren();
  $("empty").hidden=shown.length>0;
  $("empty").querySelector("h3").textContent=targets.length?tr("noMatch"):tr("empty");
  $("empty").querySelector("p").hidden=targets.length>0;
  for(const t of shown){
    const r=t.result||{},s=status(t),row=elem("tr");
    let col=td(row);col.append(elem("strong",t.label||t.host),elem("small",(t.host.includes(":")?"["+t.host+"]":t.host)+":"+t.port));if(r.issuer){const x=elem("small",r.issuer);x.title=r.issuer;col.append(x)}
    col=td(row);col.append(elem("span","● "+tr(s),"badge "+s));if(r.error){let d=elem("small",r.error);d.title=r.error;col.append(d)}
    td(row,r.days??"—");td(row,date(r.expires_at));td(row,r.checked_at?tr(r.trusted?"yes":"no"):"—");
    col=td(row);const actions=elem("div",undefined,"table-actions");
    const check=elem("button",tr("check"));check.addEventListener("click",()=>perform("/api/check/"+t.id,"POST",tr("queued")));
    const del=elem("button",tr("remove"),"del");del.addEventListener("click",()=>{if(confirm(tr("confirm")))perform("/api/targets/"+t.id,"DELETE",tr("removed"))});
    actions.append(check,del);col.append(actions);Array.from(row.cells).forEach((cell,index)=>{cell.dataset.label=tr(["endpoint","status","remaining","expiry","trust","actions"][index])});rows.append(row);
  }
}
async function load(){try{const data=await api("/api/targets");targets=data.targets;interval=data.interval;lastSync=new Date();$("demoBanner").hidden=!data.demo; if(data.demo){$("host").placeholder="example.test"; $("notify").disabled=true;}
  for(const t of targets){const s=status(t),before=lastStatuses.get(t.id);if(ready&&notifications&&s!==before&&s!=="healthy"&&s!=="pending"){try{new Notification(tr("notifyTitle"),{body:t.host+" · "+tr(s)})}catch{notifications=false}}lastStatuses.set(t.id,s)}
  ready=true;render()}catch(e){notifyText(e.message,true)}}
async function perform(path,method,message,body){try{await api(path,method,body);notifyText(message);await load();return true}catch(e){notifyText(e.message,true);return false}}
$("addForm").addEventListener("submit",async e=>{e.preventDefault();const button=e.target.querySelector("button");button.disabled=true;const ok=await perform("/api/targets","POST",tr("added"),{host:$("host").value,port:Number($("port").value),label:$("label").value,warn_days:Number($("days").value)});if(ok)e.target.reset();button.disabled=false});
$("refresh").addEventListener("click",()=>perform("/api/check","POST",tr("queued")));
$("search").addEventListener("input",render);$("filter").addEventListener("change",render);
$("lang").addEventListener("click",()=>{language=language==="en"?"ru":"en";try{localStorage.setItem("cybwatch-language",language)}catch{};translate()});
$("notify").addEventListener("click",async()=>{try{notifications=typeof Notification!=="undefined"&&await Notification.requestPermission()==="granted"}catch{notifications=false}notifyText(tr(notifications?"notificationOn":"notificationOff"),!notifications)});
translate();load();setInterval(load,3000);
