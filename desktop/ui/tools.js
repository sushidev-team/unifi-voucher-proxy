"use strict";

const readText=id=>$(id).value.trim();
const readNumber=id=>Number($(id).value)||null;
const networkMode=data=>({enterprise:"LAN · mTLS",private:"LAN · HTTPS"})[data.security?.mode] || t.local;
const renewable=data=>data.tokens.some(item=>item.state==="expired" && item.renewDays && !item.pickup);

let editingSecurity=false;
function showSecurityFields(){
  const local=$("mode").value==="local", enterprise=$("mode").value==="enterprise";
  $("tls-fields").hidden=$("tls-fields").disabled=local;
  $("ca-field").hidden=$("ca-file").disabled=!enterprise;
}
function securityStatus(data,starting){
  const settings=data.security || {mode:"local"};
  const address=settings.mode==="local"?"http://127.0.0.1":"https://"+settings.address;
  $("endpoint").textContent=address+":"+data.port;
  $("protection").textContent=[networkMode(data),$("endpoint").textContent,t.log+" · "+(settings.retention?settings.retention+" "+t.days:t.unlimited)].join("  /  ");
  const warning=data.tokens.filter(item=>item.state==="active" && item.expires && Date.parse(item.expires)-Date.now()<=7*86400000);
  $("expiring").hidden=!warning.length;
  $("expiring").textContent="≤ 7 "+t.days+" · "+warning.map(item=>item.name).join(", ");
  $("security-locked").hidden=!(data.busy||starting);
  $("secure-fields").disabled=data.busy||starting;
  if(!editingSecurity){
    $("mode").value=settings.mode;
    for(const [id,key] of Object.entries({"lan-ip":"address","cert-file":"certificate","key-file":"keyFile","ca-file":"clientCa",retention:"retention"})){
      $(id).value=settings[key]||"";
    }
    $("retention").placeholder=t.unlimited;
    showSecurityFields();
  }
}
$("security-form").oninput=()=>{editingSecurity=true;showSecurityFields()};
$("security-form").onsubmit=e=>{
  e.preventDefault();
  const mode=$("mode").value, local=mode==="local";
  const security={mode,retention:readNumber("retention"),address:local?"":readText("lan-ip"),
    certificate:local?"":readText("cert-file"),keyFile:local?"":readText("key-file"),clientCa:mode==="enterprise"?readText("ca-file"):""};
  change("secure",{security},()=>{editingSecurity=false;notify(t.saved)});
};

let editingToken=false, rotating="";
const devicePolicy=()=>({daily:readNumber("daily"),minutes:readNumber("minutes"),rate:readNumber("rate"),batch:readNumber("batch"),
  own:$("own").checked,renew:$("renew").checked});
function editDevice(item){
  editingToken=!!item;
  const form=$("client-form");
  form.reset();
  form.querySelector("h2").textContent=item?t.limits:t.newToken;
  form.querySelector(".primary").textContent=item?t.save:t.create;
  $("name").readOnly=$("sites").readOnly=!!item;
  form.querySelector(".scopes").disabled=!!item;
  $("policy").open=!!item;
  if(item){
    $("name").value=item.name;
    $("sites").value=item.sites.join(", ");
    $("days").value=String(item.renewDays||30);
    for(const scope of form.querySelectorAll("[name=scope]"))scope.checked=item.scopes.includes(scope.value);
    for(const key of ["daily","batch","minutes","rate"])$(key).value=item.policy?.[key]||"";
    for(const key of ["own","renew"])$(key).checked=!!item.policy?.[key];
  }
  $("days").disabled=editingToken&&!$("renew").checked;
  $("new-client").showModal();
}
$("renew").onchange=()=>{
  $("days").disabled=editingToken&&!$("renew").checked;
  if($("renew").checked&&!$("days").value)$("days").value="30";
};
function revealToken(token){
  $("value").textContent=token;
  $("issued").showModal();
}
function deviceActions(tools,item){
  const add=(text,action)=>{
    const button=node("button",text,"link");
    button.onclick=action;tools.append(button);
  };
  add(t.limits,()=>editDevice(item));
  if(item.pickup)add(t.newToken,()=>change("collect",{name:item.name},revealToken));
  else add(t.rotate,()=>{
    rotating=item.name;
    $("rotate-name").textContent=item.name+" · "+t.once;
    $("rotate-dialog").showModal();
  });
}
$("rotate-form").onsubmit=e=>{
  e.preventDefault();
  change("rotate",{name:rotating,days:readNumber("rotate-days")},token=>{$("rotate-dialog").close();revealToken(token)});
};

let snapshot=null, sampleText="", importRevision=0;
function resetReview(){
  ++importRevision;snapshot=null;
  $("review-panel").hidden=$("schedule").hidden=true;
  $("preview-rows").replaceChildren();
  $("consent").checked=false;
  $("smtp-pass").value=$("mail-token").value="";
}
function resetImport(){
  resetReview();sampleText="";$("rules").reset();$("schedule").reset();$("jobs").replaceChildren();
}
$("rules").oninput=resetReview;
$("ics").onchange=()=>{sampleText="";resetReview()};
$("sample").onclick=()=>{
  resetReview();$("ics").value="";
  $("domain").value="example.test";$("location").value="Studio";
  const events=[["Design Workshop","Studio","ACCEPTED"],["Online · Zoom","Studio","ACCEPTED"],
    ["Lunch","Studio","DECLINED"],["Workshop","Office","ACCEPTED"]];
  sampleText=["BEGIN:VCALENDAR","VERSION:2.0",...events.flatMap(([title,location,state],i)=>{
    const start=new Date(Date.now()+(i+1)*3600000).toISOString().slice(0,19).replace(/[-:]/g,"")+"Z";
    return ["BEGIN:VEVENT","UID:demo-"+i,"DTSTART:"+start,"SUMMARY:"+title,"LOCATION:"+location,
      "ATTENDEE;PARTSTAT="+state+":mailto:alex@example.test","END:VEVENT"];
  }),"END:VCALENDAR",""].join("\r\n");
  $("rules").requestSubmit();
};
function renderCalendarRows(parent,rows){
  if(!rows.length)return empty(parent,"calendar-icon",t.empty,"");
  const add=table(parent,[t.time,"E-Mail",t.status]);
  for(const row of rows){
    const reason=row.reason;
    const good=["sent","queued"].includes(reason);
    const when=row.starts ? date(row.starts*1000) : "—";
    const name=label(row.title||when,row.title?when:"");
    add(name,label(row.recipient||"—",good ? date(row.due*1000):""),node("span",t[reason]||t.errors,good?"pill":"pill bad"));
  }
}
function renderJobs(rows){
  renderCalendarRows($("jobs"),rows);
  $("disarm").hidden=!rows.some(row=>row.reason==="queued");
}
$("rules").onsubmit=async e=>{
  e.preventDefault();resetReview();
  const attempt=importRevision;
  const file=$("ics").files[0];
  if(!sampleText && (!file||file.size>1048576))return failure("badInput");
  try{
    const ics=sampleText||await file.text();
    if(attempt!==importRevision)return;
    const rules={location:readText("location"),domain:readText("domain"),site:readText("cal-site"),
      lead:readNumber("lead"),minutes:readNumber("cal-minutes"),max:readNumber("max-guests"),accepted:$("accepted").checked};
    const input={ics,rules};
    await change("preview",{input},({rows,digest})=>{
      if(attempt!==importRevision)return;
      snapshot={input,digest};
      const count=rows.filter(row=>row.reason==="queued").length;
      $("preview-count").textContent=count+" / "+rows.length+(sampleText?" · "+t.sample:"");
      renderCalendarRows($("preview-rows"),rows);
      $("review-panel").hidden=false;
      $("schedule").hidden=!count||!!sampleText;
      $("review-panel").scrollIntoView({block:"start"});
    });
  }catch{failure("badInput")}
};
$("schedule").oninput=e=>{if(e.target.id!=="consent")$("consent").checked=false};
$("schedule").onsubmit=e=>{
  e.preventDefault();
  if(!snapshot||sampleText||!$("consent").checked)return;
  const mail={host:readText("smtp"),sender:readText("sender"),username:readText("smtp-user"),wifi:readText("ssid")};
  const access={password:$("smtp-pass").value,token:readText("mail-token")};
  $("smtp-pass").value=$("mail-token").value="";$("consent").checked=false;
  change("schedule",{...snapshot,mail,access},()=>{resetImport();notify(t.saved)});
};
$("disarm").onclick=()=>change("clearCalendar",{},()=>{resetReview();notify(t.saved)});
