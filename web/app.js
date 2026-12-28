"use strict";
const $ = id => document.getElementById(id);
const offlineDemo = document.querySelector('meta[name="cybwatch-offline-demo"]').content === "true";
const MAX_CONFIG_BYTES = 128 * 1024;
const SESSION_PATTERN = /^[A-Za-z0-9_-]{43}$/;
let token = "";
function consumeSessionLink() {
  const match=location.hash.match(/^#session=([A-Za-z0-9_-]{43})$/);
  if(!match)return false;
  token=match[1];
  try {sessionStorage.setItem("cybwatch-session",token)} catch {}
  history.replaceState(null,"",location.pathname+location.search);
  return true;
}
if(!offlineDemo&&!consumeSessionLink()) {
  try {token=sessionStorage.getItem("cybwatch-session")||""} catch {}
}

const en={overview:"Overview",local:"Local workspace",private:"Local storage; DNS and TLS reveal endpoint names to network peers.",notifications:"Notifications",live:"Local monitor",secure:"CERTIFICATE INTELLIGENCE",title:"Certificate monitor",intro:"Check TLS expiry, certificate trust and connection status.",checkAll:"Check all",total:"Total targets",tracked:"Endpoints tracked",healthy:"Healthy",verified:"Valid and trusted",warning:"Expiring soon",threshold:"Within alert threshold",issues:"Needs attention",issuesSub:"Expiry, trust or connection",targets:"Monitored endpoints",export:"↓ Export CSV",host:"Hostname / IP",port:"Port",label:"Label",days:"Warn (days)",add:"+ Add target",all:"All statuses",pending:"Pending",endpoint:"Endpoint",status:"Status",remaining:"Days left",expiry:"Expiry UTC",trust:"Trust",actions:"Actions",empty:"No endpoints yet",emptySub:"Add a hostname to begin checking its TLS certificate.",principle:"Inspect, don't bypass.",principleSub:"CybWatch separates certificate expiry from chain and hostname verification. An untrusted certificate is never marked healthy.",footer:"Read-only TLS checks. No telemetry.",expired:"Expired",untrusted:"Untrusted",not_yet_valid:"Not yet valid",unreachable:"Unreachable",yes:"Verified",no:"Not verified",check:"Check",remove:"Remove",search:"Search endpoints",noMatch:"No matching endpoints",confirm:"Remove this target from local monitoring?",queued:"Check queued. Results will refresh automatically.",added:"Target added. Inspecting certificate…",removed:"Target removed.",updated:"Auto-check every",seconds:"s · last refreshed",notificationOn:"Browser notifications enabled for this open dashboard.",notificationOff:"Browser notification permission unavailable or denied.",notifyTitle:"Certificate needs attention",requestError:"Request failed"};
const ru={overview:"Обзор",local:"Локальный режим",private:"Данные хранятся локально; DNS и TLS раскрывают имена адресов сетевым участникам.",notifications:"Уведомления",live:"Локальный монитор",secure:"КОНТРОЛЬ СЕРТИФИКАТОВ",title:"Мониторинг сертификатов",intro:"Сроки действия TLS-сертификатов, доверие и состояние соединения.",checkAll:"Проверить все",total:"Всего адресов",tracked:"На мониторинге",healthy:"В норме",verified:"Действительны и доверены",warning:"Скоро истекают",threshold:"В пределах порога",issues:"Требуют внимания",issuesSub:"Срок, доверие или связь",targets:"Наблюдаемые адреса",export:"↓ Скачать CSV",host:"Домен / IP",port:"Порт",label:"Название",days:"Порог (дни)",add:"+ Добавить",all:"Все статусы",pending:"Ожидает",endpoint:"Адрес",status:"Статус",remaining:"Осталось дней",expiry:"Истекает (UTC)",trust:"Доверие",actions:"Действия",empty:"Пока нет адресов",emptySub:"Добавьте домен для проверки TLS-сертификата.",principle:"Проверка без обхода.",principleSub:"Срок действия оценивается отдельно от доверия цепочке и проверки имени. Недоверенный сертификат никогда не помечается как исправный.",footer:"Только проверка TLS. Без телеметрии.",expired:"Истёк",untrusted:"Не доверен",not_yet_valid:"Ещё не действует",unreachable:"Недоступен",yes:"Проверено",no:"Не проверено",check:"Проверить",remove:"Удалить",search:"Поиск адресов",noMatch:"Нет совпадений",confirm:"Удалить адрес из локального мониторинга?",queued:"Проверка запущена. Результаты обновятся автоматически.",added:"Адрес добавлен. Проверяем сертификат…",removed:"Адрес удалён.",updated:"Автопроверка каждые",seconds:"с · обновлено",notificationOn:"Уведомления включены для открытой панели.",notificationOff:"Уведомления недоступны или запрещены браузером.",notifyTitle:"Требуется внимание",requestError:"Ошибка запроса"};
let language="en";try{language=localStorage.getItem("cybwatch-language")==="ru"?"ru":"en"}catch{}
Object.assign(en,{preview:"0.3.3 · Design preview",appearance:"Appearance",themeLight:"Light theme",themeDark:"Dark theme",themeSystem:"System theme",addHeading:"Add endpoint",addHelp:"Host and alert threshold.",summary:"Certificate summary",statusFilter:"Filter by status",historyFilter:"History filter",changeLanguage:"Switch to Russian"});
Object.assign(ru,{preview:"0.3.3 · Предпросмотр",appearance:"Оформление",themeLight:"Светлая тема",themeDark:"Тёмная тема",themeSystem:"Системная тема",addHeading:"Добавить адрес",addHelp:"Адрес и порог оповещения.",summary:"Сводка сертификатов",statusFilter:"Фильтр по статусу",historyFilter:"Фильтр истории",changeLanguage:"Переключить на английский"});
en.demoBanner="DEMO · Simulated results only. No TLS connections are made.";
ru.demoBanner="ДЕМО · Только синтетические данные. TLS-соединения не выполняются.";
Object.assign(en,{history:"Certificate history & alerts",historyIntro:"Events are saved locally while the monitor is running, even if this tab is closed.",historyExport:"↓ History CSV",eventsSaved:"events saved",alertsSaved:"alerts",allEvents:"All events",onlyAlerts:"Alerts only",onlyChanges:"Certificate changes",historyEmpty:"No matching events yet",historyEmptySub:"The first result, status changes and certificate fingerprint changes appear here.",moreEvents:"Show more",first_check:"First check",status_changed:"Status changed",certificate_changed:"Certificate changed",alert:"Alert",eventInfo:"Event",eventLimit:"Last 500 events retained",showing:"Showing",of:"of",certificateObserved:"Observed unverified certificate",certificateVerified:"Observed verified certificate",fingerprint:"SHA-256",previous:"Previous",newValue:"New",additionalEvents:"new certificate events; see the local log"});
Object.assign(ru,{history:"История сертификатов и оповещения",historyIntro:"События сохраняются локально, пока монитор работает, даже при закрытой вкладке.",historyExport:"↓ История CSV",eventsSaved:"событий",alertsSaved:"оповещений",allEvents:"Все события",onlyAlerts:"Только оповещения",onlyChanges:"Изменения сертификатов",historyEmpty:"Пока нет подходящих событий",historyEmptySub:"Здесь появятся первые результаты, изменения статуса и отпечатков сертификатов.",moreEvents:"Показать ещё",first_check:"Первая проверка",status_changed:"Изменение статуса",certificate_changed:"Изменение сертификата",alert:"Внимание",eventInfo:"Событие",eventLimit:"Хранятся последние 500 событий",showing:"Показано",of:"из",certificateObserved:"Получен недоверенный сертификат",certificateVerified:"Получен доверенный сертификат",fingerprint:"SHA-256",previous:"Было",newValue:"Стало",additionalEvents:"новых событий; см. локальный журнал"});
Object.assign(en,{sessionTitle:"Open your local session",sessionHelp:"Open the private dashboard link shown in the CybWatch console, or enter its session key. Do not share the link or key.",sessionKey:"Session key",sessionOpen:"Open session",sessionError:"Invalid or expired session key. Use the link from the running CybWatch console."});
Object.assign(ru,{sessionTitle:"Открыть локальную сессию",sessionHelp:"Откройте частную ссылку, указанную в консоли запущенного CybWatch, или введите ключ сессии. Не передавайте ссылку и ключ другим.",sessionKey:"Ключ сессии",sessionOpen:"Открыть сессию",sessionError:"Ключ сессии недействителен или устарел. Используйте ссылку из консоли запущенного CybWatch."});
Object.assign(en,{
 paused:"Paused",pause:"Pause",resume:"Resume",pausedDone:"Target paused.",resumedDone:"Target resumed. Checking…",lastObserved:"Last observed",noLast:"No previous check",awaitingRefresh:"Awaiting fresh check",
 configExport:"↓ Targets JSON",configImport:"Import JSON",offlineImport:"JSON import requires the running app; this offline preview never reads local files.",
 importConfirm:"Merge this target configuration? Active new targets will be checked. Import only authorized endpoints; existing duplicates stay unchanged.",
 importSize:"Select a nonempty JSON file up to 128 KiB.",imported:"Added",duplicatesSkipped:"existing duplicates skipped",
 allTargets:"All targets",historyTarget:"History target",historyPeriod:"History period",allDates:"Any date",lastDay:"Last 24 hours",lastWeek:"Last 7 days",lastMonth:"Last 30 days"
});
Object.assign(ru,{
 paused:"На паузе",pause:"Пауза",resume:"Возобновить",pausedDone:"Мониторинг адреса приостановлен.",resumedDone:"Мониторинг возобновлён. Проверяем…",lastObserved:"Последняя проверка",noLast:"Проверок ещё не было",awaitingRefresh:"Ожидается новая проверка",
 configExport:"↓ Адреса JSON",configImport:"Импорт JSON",offlineImport:"Импорт JSON доступен в запущенной программе; автономное демо не читает локальные файлы.",
 importConfirm:"Добавить адреса из этого JSON? Новые активные адреса будут проверены. Импортируйте только разрешённые для мониторинга адреса; существующие дубликаты не изменятся.",
 importSize:"Выберите непустой JSON-файл до 128 КиБ.",imported:"Добавлено",duplicatesSkipped:"существующих дубликатов пропущено",
 allTargets:"Все адреса",historyTarget:"Адрес в истории",historyPeriod:"Период истории",allDates:"За всё время",lastDay:"Последние 24 часа",lastWeek:"Последние 7 дней",lastMonth:"Последние 30 дней"
});
en.historyIntro+=" History CSV contains all retained events.";
ru.historyIntro+=" CSV содержит все сохранённые события.";
en.checkAll="Check active targets";ru.checkAll="Проверить активные";
let targets=[],events=[],seenEvents=new Set(),ready=false,notifications=false,interval=900,lastSync=null,loading=false,eventLimit=20,historyTargetSignature="";
const tr=k=>(language==="ru"?ru:en)[k]||k;
const themeModes=["light","dark","system"];
let themeMode="system";
try{const value=localStorage.getItem("cybwatch-theme");if(themeModes.includes(value))themeMode=value}catch{}
function applyTheme(mode,persist=false){
  if(!themeModes.includes(mode))return;
  themeMode=mode;document.documentElement.dataset.theme=mode;
  for(const button of document.querySelectorAll("[data-theme-mode]")){
    button.setAttribute("aria-pressed",String(button.dataset.themeMode===mode));
    button.title=tr(button.dataset.iLabel);
  }
  if(persist)try{localStorage.setItem("cybwatch-theme",mode)}catch{}
}
const issue=s=>!["healthy","warning","pending","paused"].includes(s);
const status=t=>t.paused?"paused":(t.awaiting_refresh?"pending":(t.result?.status||"pending"));
const endpointText=t=>(t.host.includes(":")?"["+t.host+"]":t.host)+":"+t.port;
function translate(){document.documentElement.lang=language;document.querySelectorAll("[data-i]").forEach(el=>{el.textContent=tr(el.dataset.i)});document.querySelectorAll("[data-i-label]").forEach(el=>{el.setAttribute("aria-label",tr(el.dataset.iLabel))});$("lang").setAttribute("aria-label",tr("changeLanguage"));$("lang").textContent=language==="en"?"RU":"EN";$("search").placeholder=tr("search");applyTheme(themeMode);render()}
function notifyText(s,error=false){$("message").textContent=s;$("message").classList.toggle("error",error)}
async function api(url, method="GET", body) {
  const sentToken=token;
  let r = await fetch(url,{method,headers:{"X-CybWatch-Token":sentToken,"Content-Type":"application/json"},body:body===undefined?undefined:JSON.stringify(body)});
  if(r.status===403){if(token===sentToken)forgetSession();throw Error(tr("sessionError"))}
  let j=await r.json();if(!r.ok)throw Error(j.error||tr("requestError"));return j;
}
function downloadReport(selector,path,baseName) {
  document.querySelector(selector).addEventListener("click", async event => {
    event.preventDefault();
    try {
      const sentToken=token;
      const r=await fetch(path,{headers:{"X-CybWatch-Token":sentToken}});
      if(r.status===403){if(token===sentToken)forgetSession();throw Error(tr("sessionError"))}
      if(!r.ok)throw Error(tr("requestError"));
      const name=/filename="([^"]+)"/.exec(r.headers.get("Content-Disposition")||"")?.[1]||baseName;
      const link=document.createElement("a");
      const url=URL.createObjectURL(await r.blob());link.href=url;link.download=name;
      document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),2000);
    } catch(e) {notifyText(e.message,true)}
  });
}
downloadReport('[data-i="export"]',"/api/export","cybwatch.csv");
downloadReport('[data-i="historyExport"]',"/api/history/export","cybwatch-history.csv");
downloadReport('[data-i="configExport"]',"/api/targets/export","cybwatch-targets.json");
async function importConfig(file) {
  const sentToken=token;
  const r=await fetch("/api/targets/import",{method:"POST",headers:{"X-CybWatch-Token":sentToken,"Content-Type":"application/json"},body:file});
  if(r.status===403){if(token===sentToken)forgetSession();throw Error(tr("sessionError"))}
  const result=await r.json();
  if(!r.ok)throw Error(result.error||tr("requestError"));
  return result;
}
function elem(tag,text,cls){let n=document.createElement(tag);if(text!==undefined)n.textContent=text;if(cls)n.className=cls;return n}
function td(trNode,text){const n=elem("td",text);trNode.append(n);return n}
function date(value){return value?new Date(value).toISOString().slice(0,10):"—"}
function renderHistory(){
 const targetFilter=$("eventTarget"),prior=targetFilter.value;
 const signature=JSON.stringify([language,...targets.map(t=>[t.id,t.label,t.host,t.port])]);
 if(signature!==historyTargetSignature){
   historyTargetSignature=signature;
   const option=elem("option",tr("allTargets"));option.value="all";
   targetFilter.replaceChildren(option);
   for(const target of targets){const choice=elem("option",(target.label?target.label+" · ":"")+endpointText(target));choice.value=target.id;targetFilter.append(choice)}
   targetFilter.value=targets.some(t=>t.id===prior)?prior:"all";
 }
 const filter=$("eventFilter").value,windowName=$("eventWindow").value;
 const periods={day:86400000,week:7*86400000,month:30*86400000};
 const cutoff=periods[windowName]?Date.now()-periods[windowName]:null;
 const shown=events.slice().reverse().filter(e=>
   (filter==="all"||(filter==="alerts"?e.alert:e.kind===filter))
   &&(targetFilter.value==="all"||e.target_id===targetFilter.value)
   &&(cutoff===null||Date.parse(e.checked_at)>=cutoff));
 $("eventTotal").textContent=events.length;$("alertTotal").textContent=events.filter(e=>e.alert).length;
 $("eventEmpty").hidden=shown.length>0;
 const box=$("eventRows");box.replaceChildren();
 for(const event of shown.slice(0,eventLimit)){
   const row=elem("article",undefined,"event-row"),main=elem("div");
   const endpoint=(event.host.includes(":")?"["+event.host+"]":event.host)+":"+event.port;
   const title=elem("strong",tr(event.kind));main.append(title,elem("small",(event.label?event.label+" · ":"")+endpoint));
   if(event.kind==="certificate_changed"){
     const note=elem("small",tr(event.trusted?"certificateVerified":"certificateObserved"));main.append(note);
     const fp=elem("small",tr("fingerprint")+" · "+event.previous_fingerprint.slice(0,12)+"… → "+event.fingerprint.slice(0,12)+"…");fp.title=event.previous_fingerprint+" → "+event.fingerprint;main.append(fp);
     main.append(elem("small",tr("expiry")+": "+date(event.previous_expires_at)+" → "+date(event.expires_at)));
   }else if(event.previous_status){main.append(elem("small",tr(event.previous_status)+" → "+tr(event.status)))}
   else{main.append(elem("small",tr(event.status)))}
   const right=elem("div",undefined,"event-meta");
   right.append(elem("span",event.alert?tr("alert"):tr("eventInfo"),"badge "+(event.alert?"untrusted":"healthy")));
   if(event.checked_at){let timestamp=new Date(event.checked_at);right.append(elem("small",Number.isNaN(timestamp.getTime())?"—":timestamp.toISOString().replace("T"," ").slice(0,16)+" UTC"))}
   row.append(main,right);box.append(row);
 }
 $("eventCount").textContent=tr("showing")+" "+Math.min(eventLimit,shown.length)+" "+tr("of")+" "+shown.length+" · "+tr("eventLimit");
 $("showMore").hidden=eventLimit>=shown.length;
}
function render(){
  const counter={healthy:0,warning:0,issues:0};
  for(const t of targets){const s=status(t);if(s==="healthy")counter.healthy++;else if(s==="warning")counter.warning++;else if(issue(s))counter.issues++}
  $("total").textContent=targets.length;$("pausedCount").textContent=tr("paused")+": "+targets.filter(t=>t.paused).length;
  for(const k of Object.keys(counter))$(k).textContent=counter[k];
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
    col=td(row);col.append(elem("span","● "+tr(s),"badge "+s));if(t.paused||t.awaiting_refresh){const last=r.status?tr("lastObserved")+": "+tr(r.status):tr("noLast");col.append(elem("small",t.awaiting_refresh?tr("awaitingRefresh")+" · "+last:last));}if(r.error){let d=elem("small",r.error);d.title=r.error;col.append(d)}
    td(row,r.days??"—");td(row,date(r.expires_at));td(row,r.checked_at?tr(r.trusted?"yes":"no"):"—");
    col=td(row);const actions=elem("div",undefined,"table-actions");
    const check=elem("button",tr("check"));check.disabled=Boolean(t.paused);check.addEventListener("click",()=>perform("/api/check/"+t.id,"POST",tr("queued")));
    const toggle=elem("button",tr(t.paused?"resume":"pause"));toggle.addEventListener("click",()=>perform("/api/targets/"+t.id+"/"+(t.paused?"resume":"pause"),"POST",tr(t.paused?"resumedDone":"pausedDone")));
    const del=elem("button",tr("remove"),"del");del.addEventListener("click",()=>{if(confirm(tr("confirm")))perform("/api/targets/"+t.id,"DELETE",tr("removed"))});
    actions.append(check,toggle,del);col.append(actions);Array.from(row.cells).forEach((cell,index)=>{cell.dataset.label=tr(["endpoint","status","remaining","expiry","trust","actions"][index])});rows.append(row);
  }
  renderHistory();
}
async function load(){
 if(loading||(!offlineDemo&&!SESSION_PATTERN.test(token)))return;loading=true;
 try{
  const data=await api("/api/targets");targets=data.targets;events=data.events||[];interval=data.interval;lastSync=new Date();$("demoBanner").hidden=!data.demo;
  $("workspace").hidden=false;$("sessionGate").hidden=true;$("notify").disabled=Boolean(data.demo);
  if(data.demo){$("host").placeholder="example.test"; $("notify").disabled=true;}
  const recent=events.filter(e=>!seenEvents.has(e.id)&&(e.alert||e.kind==="certificate_changed"));
  if(ready&&notifications&&!data.demo&&recent.length){
   const event=recent[recent.length-1];
   const message=recent.length===1?event.host+" · "+tr(event.kind)+" · "+tr(event.status):recent.length+" "+tr("additionalEvents");
   try{new Notification(tr("notifyTitle"),{body:message})}catch{notifications=false}
  }
  seenEvents=new Set(events.map(e=>e.id));ready=true;render();
 }catch(e){
   if(!offlineDemo && $("workspace").hidden)$("sessionMessage").textContent=e.message;
   else notifyText(e.message,true)
 }
 finally{loading=false}
}
async function perform(path,method,message,body){try{await api(path,method,body);notifyText(message);while(loading)await new Promise(resolve=>setTimeout(resolve,25));await load();return true}catch(e){notifyText(e.message,true);return false}}
$("addForm").addEventListener("submit",async e=>{e.preventDefault();const button=e.target.querySelector("button");button.disabled=true;const ok=await perform("/api/targets","POST",tr("added"),{host:$("host").value,port:Number($("port").value),label:$("label").value,warn_days:Number($("days").value)});if(ok)e.target.reset();button.disabled=false});
$("refresh").addEventListener("click",()=>perform("/api/check","POST",tr("queued")));
$("importTargets").addEventListener("click",()=>{if(!offlineDemo)$("importFile").click()});
$("importFile").addEventListener("change",async()=>{
  if(offlineDemo){$("importFile").value="";return}
  const file=$("importFile").files[0];$("importFile").value="";
  if(!file)return;
  if(file.size<1||file.size>MAX_CONFIG_BYTES){notifyText(tr("importSize"),true);return}
  if(!confirm(tr("importConfirm")))return;
  $("importTargets").disabled=true;
  try{
    const result=await importConfig(file);
    notifyText(tr("imported")+": "+result.added+" · "+result.skipped+" "+tr("duplicatesSkipped"));
    while(loading)await new Promise(resolve=>setTimeout(resolve,25));
    await load();
  }catch(e){notifyText(e.message,true)}
  finally{$("importTargets").disabled=false}
});
for(const id of ["eventFilter","eventTarget","eventWindow"])$(id).addEventListener("change",()=>{eventLimit=20;renderHistory()});
$("showMore").addEventListener("click",()=>{eventLimit+=20;renderHistory()});
$("search").addEventListener("input",render);$("filter").addEventListener("change",render);
document.querySelectorAll("[data-theme-mode]").forEach(b=>b.addEventListener("click",()=>applyTheme(b.dataset.themeMode,true)));
$("lang").addEventListener("click",()=>{language=language==="en"?"ru":"en";try{localStorage.setItem("cybwatch-language",language)}catch{};translate()});
$("notify").addEventListener("click",async()=>{try{notifications=typeof Notification!=="undefined"&&await Notification.requestPermission()==="granted"}catch{notifications=false}notifyText(tr(notifications?"notificationOn":"notificationOff"),!notifications)});
function forgetSession() {
  token="";
  try{sessionStorage.removeItem("cybwatch-session")}catch{}
  targets=[];events=[];seenEvents=new Set();ready=false;notifications=false;lastSync=null;
  $("workspace").hidden=true;$("sessionGate").hidden=false;$("notify").disabled=true;
  $("sessionMessage").textContent=tr("sessionError");render();
}
$("sessionForm").addEventListener("submit",event=>{
  event.preventDefault();
  const candidate=$("sessionInput").value.trim();
  $("sessionInput").value="";
  if(!SESSION_PATTERN.test(candidate)){$("sessionMessage").textContent=tr("sessionError");return}
  token=candidate;
  try {sessionStorage.setItem("cybwatch-session",token)} catch {}
  $("sessionMessage").textContent="";
  load();
});
translate();
if(offlineDemo){$("workspace").hidden=false;$("sessionGate").hidden=true;$("importTargets").disabled=true;$("importFile").disabled=true;$("offlineImportNote").hidden=false;load()}
else {
  $("sessionGate").hidden=false;$("notify").disabled=true;load();
  window.addEventListener("hashchange",()=>{if(consumeSessionLink())load()});
}
setInterval(load,3000);
