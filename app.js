'use strict';
const W=crypto.subtle, UTF=new TextEncoder(), TEXT=new TextDecoder('utf-8',{fatal:true});
const $=id=>document.getElementById(id), rand=n=>crypto.getRandomValues(new Uint8Array(n));
const b64=x=>btoa(String.fromCharCode(...new Uint8Array(x))), unb64=x=>Uint8Array.from(atob(x),c=>c.charCodeAt(0));
const derive=async(password,salt)=>W.deriveKey({name:'PBKDF2',salt,iterations:600000,hash:'SHA-256'},await W.importKey('raw',UTF.encode(password),'PBKDF2',false,['deriveKey']),{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
const rsa={name:'RSA-OAEP',hash:'SHA-256'};
const aadWrap=UTF.encode('work-dashboard-key-v1'), aadData=UTF.encode('work-dashboard-data-v1');
async function get(file){const r=await fetch(file,{cache:'no-store',credentials:'omit',referrerPolicy:'no-referrer'});if(!r.ok){const e=new Error('Read error');e.code=r.status;throw e}return r.json()}
function setup(){
 const form=$('provision'),button=$('generate'),s=$('setup-status'),input=$('provision-password');
 form.onsubmit=async event=>{event.preventDefault();button.disabled=true;s.textContent='جاري تجهيز القفل…';try{
   const pw=input.value;input.value='';if(pw.length<28)throw Error();
   const salt=rand(16),iv=rand(12),pair=await W.generateKey({...rsa,modulusLength:3072,publicExponent:Uint8Array.of(1,0,1)},true,['encrypt','decrypt']);
   const [pub,priv,wrap]=await Promise.all([W.exportKey('spki',pair.publicKey),W.exportKey('pkcs8',pair.privateKey),derive(pw,salt)]);
   const encrypted=await W.encrypt({name:'AES-GCM',iv,additionalData:aadWrap},wrap,priv);new Uint8Array(priv).fill(0);
   const receipt={v:1,spki:b64(pub),salt:b64(salt),iv:b64(iv),wrapped:b64(encrypted)};
   const out=$('receipt');out.value=JSON.stringify(receipt);out.hidden=false;form.hidden=true;s.textContent='تم تجهيز القفل.';
 }catch{button.disabled=false;s.textContent='الإعداد ما اكتملش.'}};
}
function render(html){
 const doc=new DOMParser().parseFromString(html,'text/html'), tags=new Set(['DIV','SECTION','ARTICLE','H1','H2','H3','H4','P','UL','OL','LI','BLOCKQUOTE','A','STRONG','EM','BR','HR','DETAILS','SUMMARY','TABLE','THEAD','TBODY','TR','TH','TD','CODE','SPAN','TIME']);
 const allowed=new Set(['www.youtube.com','youtu.be','www.instagram.com','www.tiktok.com','x.com','moeldeken.github.io','github.com']);
 function node(n){if(n.nodeType===Node.TEXT_NODE)return document.createTextNode(n.textContent);if(n.nodeType!==Node.ELEMENT_NODE||!tags.has(n.tagName))return document.createDocumentFragment();const el=document.createElement(n.tagName);if(n.tagName==='A'){try{const u=new URL(n.getAttribute('href'));if(u.protocol==='https:'&&allowed.has(u.hostname)&&!u.username&&!u.password){el.href=u.href;el.target='_blank';el.rel='noopener noreferrer'}}catch{}}const dir=n.getAttribute('dir');if(['rtl','ltr','auto'].includes(dir))el.dir=dir;for(const ch of n.childNodes)el.append(node(ch));return el}
 $('data').replaceChildren(...Array.from(doc.body.childNodes,node));
}
function gate(){
 const form=$('unlock'),field=$('password'),status=$('status'), info=$('refresh-status'), open=$('open');let key=null, env=null,timer=null,busy=false;
 async function refresh(manual=false){if(!key||busy)return;busy=true;const old=key;try{const p=await get('payload.json');if(p.v!==1)throw Error();const raw=await W.decrypt(rsa,old,unb64(p.key));const contentKey=await W.importKey('raw',raw,'AES-GCM',false,['decrypt']);new Uint8Array(raw).fill(0);const html=await W.decrypt({name:'AES-GCM',iv:unb64(p.iv),additionalData:aadData},contentKey,unb64(p.data));if(key!==old)return;render(TEXT.decode(html));new Uint8Array(html).fill(0);info.textContent=manual?'تم التحقق من آخر نسخة.':''}catch{if(key===old){info.textContent='ما قدرناش نجيب آخر نسخة. جرّب التحديث تاني.';if(open.hidden)throw Error()}}finally{busy=false}}
 get('envelope.json').then(e=>{if(e.v!==1)throw Error();env=e;form.hidden=false;status.textContent='';}).catch(e=>{if(e.code===404){status.textContent='اللوحة لسه ما اتفعّلتش.';$('setup').hidden=false}else status.textContent='تعذّر تحميل القفل. جرّب تحديث الصفحة.'});
 form.onsubmit=async e=>{e.preventDefault();if(busy||!env)return;const button=form.querySelector('button');button.disabled=true;status.textContent='جاري فتح اللوحة…';try{
  const pw=field.value;field.value='';const wrapping=await derive(pw,unb64(env.salt));const bytes=await W.decrypt({name:'AES-GCM',iv:unb64(env.iv),additionalData:aadWrap},wrapping,unb64(env.wrapped));key=await W.importKey('pkcs8',bytes,rsa,false,['decrypt']);new Uint8Array(bytes).fill(0);
  await refresh();$('gate').hidden=true;open.hidden=false;timer=setInterval(()=>refresh(),30*60*1000);
 }catch{key=null;status.textContent='كلمة المرور غير صحيحة أو اللوحة غير متاحة. جرّب تاني.';field.focus()}finally{button.disabled=false}};
 $('lock').onclick=()=>{key=null;field.value='';clearInterval(timer);$('data').replaceChildren();info.textContent='';open.hidden=true;$('gate').hidden=false;status.textContent='';field.focus()};$('reload').onclick=()=>refresh(true);
 window.addEventListener('pagehide',()=>{if(key)$('lock').click()});
}
if($('generate'))setup();else gate();
