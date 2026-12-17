/* MK Face Auth v3 — botão na tela de login, sem loop de mutação — reconhecimento facial opcional, mantendo senha e permissões.
   O rosto só libera, neste aparelho, a credencial que a própria pessoa cadastrou.
   Depois disso o login original do sistema é preenchido e acionado normalmente;
   nenhuma permissão é criada ou ampliada por este módulo. Foto não é salva. */
(function(){
'use strict';
var CFG=window.MK_FACE_AUTH||{};
var SYSTEM=String(CFG.system||location.pathname||'sistema').replace(/[^a-z0-9_-]/gi,'-').toLowerCase();
var SYSTEM_NAME=CFG.systemName||document.title||'Sistema MK';
var STORE='mk-face-auth-v1:'+SYSTEM;
var MODEL_BASES=[
 'https://cdn.jsdelivr.net/npm/@vladmandic/face-api@1.7.14/model/',
 'https://unpkg.com/@vladmandic/face-api@1.7.14/model/',
 'https://justadudewhohacks.github.io/face-api.js/models'
];
var SCRIPT_URLS=[
 'https://cdn.jsdelivr.net/npm/@vladmandic/face-api@1.7.14/dist/face-api.js',
 'https://unpkg.com/@vladmandic/face-api@1.7.14/dist/face-api.js'
];
var stream=null,pendingCredential=null,pendingUntil=0,lastPromptCredential=null,modelsReady=false,loadingModels=null;
function $(id){return document.getElementById(id)}
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]})}
function profiles(){try{var x=JSON.parse(localStorage.getItem(STORE)||'[]');return Array.isArray(x)?x:[]}catch(e){return[]}}
function saveProfiles(x){localStorage.setItem(STORE,JSON.stringify(x))}
function b64(buf){var b=new Uint8Array(buf),s='';for(var i=0;i<b.length;i++)s+=String.fromCharCode(b[i]);return btoa(s)}
function unb64(s){var x=atob(s),b=new Uint8Array(x.length);for(var i=0;i<x.length;i++)b[i]=x.charCodeAt(i);return b.buffer}
function idbKey(){
 return new Promise(function(resolve,reject){
  var req=indexedDB.open('mk-face-auth-keys',1);
  req.onupgradeneeded=function(){req.result.createObjectStore('keys')};
  req.onerror=function(){reject(req.error)};
  req.onsuccess=function(){
   var db=req.result,tx=db.transaction('keys','readwrite'),st=tx.objectStore('keys'),get=st.get(SYSTEM);
   get.onerror=function(){reject(get.error)};
   get.onsuccess=function(){
    if(get.result){resolve(get.result);return}
    crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']).then(function(key){
     var put=st.put(key,SYSTEM);put.onsuccess=function(){resolve(key)};put.onerror=function(){reject(put.error)};
    },reject);
   };
  };
 });
}
function encryptCredential(cred){
 return idbKey().then(function(key){
  var iv=crypto.getRandomValues(new Uint8Array(12));
  var data=new TextEncoder().encode(JSON.stringify(cred));
  return crypto.subtle.encrypt({name:'AES-GCM',iv:iv},key,data).then(function(cipher){
   return {iv:b64(iv.buffer),cipher:b64(cipher)};
  });
 });
}
function decryptCredential(p){
 return idbKey().then(function(key){
  return crypto.subtle.decrypt({name:'AES-GCM',iv:new Uint8Array(unb64(p.iv))},key,unb64(p.cipher));
 }).then(function(buf){return JSON.parse(new TextDecoder().decode(buf))});
}
function visible(el){
 if(!el)return false;var r=el.getBoundingClientRect(),st=getComputedStyle(el);
 if(!(r.width>0&&r.height>0&&st.display!=='none'&&st.visibility!=='hidden'&&Number(st.opacity)!==0))return false;
 for(var a=el.parentElement;a&&a!==document.body;a=a.parentElement){
  if(getComputedStyle(a).display==='none')return false;
 }
 return true;
}
function passwordFields(){return Array.prototype.slice.call(document.querySelectorAll('input[type="password"]')).filter(function(el){return visible(el)&&!el.closest('#mkFacePanel')})}
function loginPassword(){
 var pws=passwordFields().filter(function(el){
  var hint=((el.id||'')+' '+(el.name||'')+' '+(el.autocomplete||'')+' '+(el.placeholder||'')).toLowerCase();
  return !/(nova|new|confirm|repita|fpass|alterar|trocar)/.test(hint);
 });
 if(!pws.length)return null;
 pws.sort(function(a,b){
  function score(el){var h=((el.id||'')+' '+(el.autocomplete||'')).toLowerCase(),s=0;
   if(el.closest('#mk-gate-login'))s+=50; if(/gate-pass|login.*pass|pass.*login/.test(h))s+=40;
   if(el.autocomplete==='current-password')s+=20; if(el.closest('[id*="login" i],[class*="login" i]'))s+=10; return s}
  return score(b)-score(a)});
 return pws[0];
}
function loginFieldsNear(pw){
 var root=(pw&&(pw.closest('form')||pw.closest('[role="dialog"]')||pw.parentElement))||document;
 var fields=Array.prototype.slice.call(root.querySelectorAll('input')).filter(function(el){
  if(!visible(el)||el===pw)return false;
  var t=(el.type||'text').toLowerCase(),hint=((el.id||'')+' '+(el.name||'')+' '+(el.placeholder||'')+' '+(el.autocomplete||'')).toLowerCase();
  return (t==='text'||t==='email'||t==='tel')&&/(login|usu[aá]rio|user|email|e-mail|matr[ií]cula|c[oó]digo)/.test(hint);
 });
 if(!fields.length&&root!==document)fields=loginFieldsNear(null);
 return fields;
}
function currentCredential(){
 var pw=loginPassword();
 if(!pw&&lastPromptCredential)return lastPromptCredential;
 if(!pw)return {login:'',password:''};
 var logins=loginFieldsNear(pw),login='';
 for(var j=0;j<logins.length;j++)if(logins[j].value){login=logins[j].value.trim();break}
 return {login:login,password:pw.value};
}
function setValue(el,value){
 if(!el)return;
 var proto=el.tagName==='TEXTAREA'?HTMLTextAreaElement.prototype:HTMLInputElement.prototype;
 var setter=Object.getOwnPropertyDescriptor(proto,'value');
 if(setter&&setter.set)setter.set.call(el,value);else el.value=value;
 el.dispatchEvent(new Event('input',{bubbles:true}));
 el.dispatchEvent(new Event('change',{bubbles:true}));
}
function submitLogin(pw){
 var root=(pw&&(pw.closest('form')||pw.closest('[role="dialog"]')||document.body))||document.body;
 var buttons=Array.prototype.slice.call(root.querySelectorAll('button,input[type="submit"],[role="button"]')).filter(visible);
 var preferred=buttons.filter(function(b){
  var t=((b.innerText||b.value||'')+' '+(b.id||'')).toLowerCase();
  return /(entrar|login|acessar|desbloquear|confirmar|continuar|ok)/.test(t)&&!/(rosto|facial|cancelar|fechar|sair|esqueci|nova senha|alterar)/.test(t);
 });
 var btn=preferred[0]||buttons.filter(function(b){return b.type==='submit'})[0];
 if(btn){btn.click();return true}
 var form=pw&&pw.closest('form');
 if(form){if(form.requestSubmit)form.requestSubmit();else form.submit();return true}
 if(pw){pw.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true}));pw.dispatchEvent(new KeyboardEvent('keyup',{key:'Enter',bubbles:true}));return true}
 return false;
}
function applyCredential(cred){
 var pw=loginPassword();
 if(!pw){
  pendingCredential=cred;pendingUntil=Date.now()+120000;
  toast('Rosto reconhecido. Agora toque na opção que pede a senha; ela será preenchida neste aparelho.');
  return false;
 }
 if(cred.login){
  var logins=loginFieldsNear(pw);
  if(logins.length)setValue(logins[0],cred.login);
 }
 setValue(pw,cred.password||'');
 closePanel();
 setTimeout(function(){submitLogin(pw)},80);
 return true;
}
/* Sistemas que pedem senha por prompt(): o rosto libera uma única resposta. */
var nativePrompt=window.prompt;
window.prompt=function(message,defaultValue){
 var msg=String(message||'');
 if(/senha/i.test(msg)&&pendingCredential&&Date.now()<pendingUntil){
  var cred=pendingCredential;pendingCredential=null;pendingUntil=0;
  lastPromptCredential=cred;
  return cred.password||'';
 }
 var answer=nativePrompt.call(window,message,defaultValue);
 if(/senha/i.test(msg)&&answer){
  lastPromptCredential={login:'',password:String(answer)};
  updateButton();
 }
 return answer;
};
function loadScript(url){
 return new Promise(function(resolve,reject){
  var s=document.createElement('script');s.src=url;s.async=true;
  s.onload=resolve;s.onerror=reject;document.head.appendChild(s);
 });
}
function ensureFaceApi(){
 if(window.faceapi)return Promise.resolve();
 var chain=Promise.reject();
 SCRIPT_URLS.forEach(function(url){chain=chain.catch(function(){return loadScript(url)})});
 return chain.then(function(){if(!window.faceapi)throw new Error('biblioteca facial indisponível')});
}
function ensureModels(){
 if(modelsReady)return Promise.resolve();
 if(loadingModels)return loadingModels;
 loadingModels=ensureFaceApi().then(function(){
  var chain=Promise.reject();
  MODEL_BASES.forEach(function(base){
   chain=chain.catch(function(){
    return Promise.all([
     faceapi.nets.tinyFaceDetector.loadFromUri(base),
     faceapi.nets.faceLandmark68Net.loadFromUri(base),
     faceapi.nets.faceRecognitionNet.loadFromUri(base)
    ]);
   });
  });
  return chain;
 }).then(function(){modelsReady=true;loadingModels=null}).catch(function(e){loadingModels=null;throw e});
 return loadingModels;
}
function stopCamera(){
 if(stream){stream.getTracks().forEach(function(t){t.stop()});stream=null}
 var v=$('mkFaceVideo');if(v)v.srcObject=null;
}
function setStatus(text,error){
 var el=$('mkFaceStatus');if(!el)return;
 el.textContent=text;el.style.color=error?'#fca5a5':'#fde68a';
}
function captureDescriptor(){
 setStatus('Preparando reconhecimento facial…');
 return ensureModels().then(function(){
  if(!navigator.mediaDevices||!navigator.mediaDevices.getUserMedia)throw new Error('câmera não disponível neste aparelho');
  return navigator.mediaDevices.getUserMedia({video:{facingMode:'user',width:{ideal:640},height:{ideal:640}},audio:false});
 }).then(function(s){
  stream=s;var video=$('mkFaceVideo');video.srcObject=s;
  return video.play().then(function(){return video});
 }).then(function(video){
  setStatus('Olhe para a câmera e mantenha o rosto no centro.');
  var started=Date.now(),samples=[];
  return new Promise(function(resolve,reject){
   function attempt(){
    if(Date.now()-started>20000){stopCamera();reject(new Error('rosto não encontrado. Melhore a luz e tente novamente.'));return}
    faceapi.detectSingleFace(video,new faceapi.TinyFaceDetectorOptions({inputSize:320,scoreThreshold:.4}))
     .withFaceLandmarks().withFaceDescriptor().then(function(result){
      if(result&&result.descriptor){
       samples.push(Array.from(result.descriptor));
       setStatus('Rosto localizado. Mantenha-se parado por um instante…');
       if(samples.length>=2){
        var d=distance(samples[0],samples[1]);
        if(d>.65){samples=[samples[1]];setStatus('Quase lá. Mantenha o rosto no centro, com boa luz…');}
        else{
         stopCamera();
         var media=samples[0].map(function(v,i){return (v+samples[1][i])/2});
         resolve(media);return;
        }
       }
      }
      setTimeout(attempt,350);
     }).catch(function(){setTimeout(attempt,450)});
   }
   attempt();
  });
 }).catch(function(e){
  stopCamera();
  if(e&&(e.name==='NotAllowedError'||e.name==='SecurityError'))throw new Error('câmera bloqueada neste aparelho. Permita a câmera para este site e tente de novo, ou entre com a senha.');
  if(e&&e.name==='NotFoundError')throw new Error('nenhuma câmera encontrada neste aparelho. Entre com a senha.');
  throw e;
 });
}
function distance(a,b){
 var sum=0;for(var i=0;i<Math.min(a.length,b.length);i++){var d=a[i]-b[i];sum+=d*d}
 return Math.sqrt(sum);
}
function enroll(){
 var label=($('mkFaceLabel').value||'').trim();
 var login=($('mkFaceLogin').value||'').trim();
 var password=$('mkFacePassword').value||'';
 if(!login){setStatus('Digite o login para cadastrar o rosto. Use o mesmo login da tela de entrada.',true);var li=$('mkFaceLogin');if(li)li.focus();return}
 if(!password){setStatus('Digite a senha atual para cadastrar o rosto. A senha continuará funcionando normalmente.',true);var pi=$('mkFacePassword');if(pi)pi.focus();return}
 if(!label)label=login||'Administrador';
 setBusy(true);
 captureDescriptor().then(function(descriptor){
  return encryptCredential({login:login,password:password}).then(function(enc){
   var list=profiles().filter(function(p){return !(p.label===label&&p.login===login)});
   list.push({id:Date.now().toString(36),label:label,login:login,descriptor:descriptor,iv:enc.iv,cipher:enc.cipher,createdAt:new Date().toISOString()});
   saveProfiles(list);
   $('mkFacePassword').value='';
   setStatus('Rosto cadastrado neste aparelho para '+label+'. A senha continua opcional como reserva.');
   renderProfiles();updateButton();
  });
 }).catch(function(e){setStatus(e.message||'Não foi possível cadastrar o rosto.',true)}).then(function(){setBusy(false)});
}
function loginWithFace(){
 var list=profiles();
 if(!list.length){setStatus('Nenhum rosto cadastrado neste aparelho. Cadastre primeiro usando a senha atual.',true);return}
 setBusy(true);
 captureDescriptor().then(function(descriptor){
  var best=null,bestDistance=Infinity;
  list.forEach(function(p){var d=distance(descriptor,p.descriptor||[]);if(d<bestDistance){bestDistance=d;best=p}});
  if(!best||bestDistance>.6)throw new Error('rosto não reconhecido. Use a senha ou tente novamente com boa luz.');
  setStatus('Rosto reconhecido: '+best.label+'. Entrando com as permissões do login cadastrado…');
  return decryptCredential(best).then(function(cred){
   if(!applyCredential(cred))closePanel();
  });
 }).catch(function(e){setStatus(e.message||'Não foi possível entrar com o rosto.',true)}).then(function(){setBusy(false)});
}
function setBusy(busy){
 ['mkFaceEnroll','mkFaceLoginBtn'].forEach(function(id){var el=$(id);if(el)el.disabled=busy});
}
function renderProfiles(){
 var box=$('mkFaceProfiles');if(!box)return;
 var list=profiles();
 if(!list.length){box.innerHTML='<p style="margin:8px 0;color:#cbd5e1">Nenhum rosto cadastrado neste aparelho.</p>';return}
 box.innerHTML=list.map(function(p){
  return '<div style="display:flex;align-items:center;justify-content:space-between;gap:10px;padding:8px 0;border-top:1px solid #334155"><span>👤 '+esc(p.label)+(p.login?' <small style="color:#94a3b8">('+esc(p.login)+')</small>':'')+'</span><button type="button" data-mk-face-remove="'+esc(p.id)+'" style="background:#7f1d1d;color:#fff;border:0;border-radius:9px;padding:7px 10px;font-weight:700">Remover</button></div>';
 }).join('');
 Array.prototype.forEach.call(box.querySelectorAll('[data-mk-face-remove]'),function(btn){
  btn.onclick=function(){
   if(!confirm('Remover este rosto deste aparelho? A senha continuará funcionando.'))return;
   saveProfiles(profiles().filter(function(p){return p.id!==btn.getAttribute('data-mk-face-remove')}));
   renderProfiles();updateButton();setStatus('Rosto removido deste aparelho.');
  };
 });
}
function toast(text){
 var el=$('mkFaceToast');
 if(!el){el=document.createElement('div');el.id='mkFaceToast';el.style.cssText='position:fixed;left:50%;bottom:82px;transform:translateX(-50%);z-index:2147483647;pointer-events:none;background:#111827;color:#fff;border:1px solid #f5b301;border-radius:14px;padding:12px 16px;font:600 14px system-ui;max-width:min(92vw,460px);text-align:center;box-shadow:0 12px 35px rgba(0,0,0,.45)';document.body.appendChild(el)}
 el.textContent=text;el.style.display='block';
 clearTimeout(el._t);el._t=setTimeout(function(){el.style.display='none'},6000);
}
function closePanel(){
 stopCamera();var p=$('mkFacePanel');if(p)p.style.display='none';
}
function openPanel(){
 var p=$('mkFacePanel');if(!p)return;
 var cred=currentCredential();
 if(cred.login&&!$('mkFaceLogin').value)$('mkFaceLogin').value=cred.login;
 if(cred.password&&!$('mkFacePassword').value)$('mkFacePassword').value=cred.password;
 if(cred.login&&!$('mkFaceLabel').value)$('mkFaceLabel').value=cred.login;
 p.style.display='flex';renderProfiles();
 if(profiles().length)setStatus('Toque em “Entrar com o rosto” ou cadastre outra pessoa autorizada.');
 else if(cred.login&&cred.password)setStatus('Login e senha conferidos da tela de entrada. Toque em “Cadastrar rosto neste aparelho” e olhe para a câmera.');
 else setStatus('Primeiro digite login e senha na tela de entrada (ou nos campos abaixo) e depois toque em “Cadastrar rosto neste aparelho”.');
}
function excluded(){
 var q=location.search+location.hash;
 if(CFG.excludeQuery&&new RegExp(CFG.excludeQuery).test(q))return true;
 if(document.body&&document.body.classList.contains('client-sign-mode'))return true;
 return false;
}
function placeButton(){
 var box=$('mkFaceLoginBox'),btn=$('mkFaceButton');if(!box||!btn)return false;
 var pw=loginPassword();if(!pw){box.style.display='none';return false}
 var root=pw.closest('form')||pw.closest('#mk-gate-login')||pw.closest('[role="dialog"]')||pw.parentElement;
 var buttons=root?Array.prototype.slice.call(root.querySelectorAll('button,input[type="submit"]')).filter(visible):[];
 var submit=buttons.filter(function(b){var tx=((b.innerText||b.value||'')+' '+(b.id||'')).toLowerCase();return /(entrar|login|acessar|desbloquear|confirmar|continuar)/.test(tx)&&!/(rosto|facial|esqueci|nova senha|alterar|trocar|cancelar)/.test(tx)})[0];
 var anchor=submit||pw;
 if(box.parentNode!==anchor.parentNode||box.previousElementSibling!==anchor)anchor.insertAdjacentElement('afterend',box);
 if(box.style.display!=='block')box.style.display='block';
 var rotulo=profiles().length?'👤 Entrar com o rosto':'👤 Cadastrar rosto para entrar';
 if(btn.textContent!==rotulo)btn.textContent=rotulo;
 return true;
}
function updateButton(){
 var btn=$('mkFaceButton'),box=$('mkFaceLoginBox');if(!btn)return;
 if(excluded()){if(box&&box.style.display!=='none')box.style.display='none';if(btn.style.display!=='none')btn.style.display='none';return}
 if(CFG.configOnly){if(box&&box.style.display!=='none')box.style.display='none';if(btn.style.display!=='flex')btn.style.display='flex';if(btn.textContent!=='⚙')btn.textContent='⚙';btn.title='Configurar rosto do administrador';return}
 if(btn.style.display!=='flex')btn.style.display='flex';
 if(!placeButton()&&box&&box.style.display!=='none')box.style.display='none';
}
function build(){
 if($('mkFaceButton'))return;
 var style=document.createElement('style');
 style.textContent='#mkFaceLoginBox{display:none;margin:14px 0 4px;width:100%;box-sizing:border-box}#mkFaceLoginBox .mk-face-or{display:flex;align-items:center;gap:10px;margin:0 0 10px;color:#94a3b8;font:600 13px system-ui}#mkFaceLoginBox .mk-face-or:before,#mkFaceLoginBox .mk-face-or:after{content:"";height:1px;background:#475569;flex:1}#mkFaceButton{display:none;align-items:center;justify-content:center;gap:7px;width:100%;box-sizing:border-box;background:#111827;color:#f5b301;border:1px solid #f5b301;border-radius:13px;padding:13px 15px;font:800 15px system-ui;cursor:pointer;pointer-events:auto!important;touch-action:manipulation}#mkFaceConfigLink{pointer-events:auto!important;touch-action:manipulation;display:block;margin:7px auto 0;background:none;border:0;color:#94a3b8;font:600 12px system-ui;cursor:pointer;padding:4px}body.mk-face-config-only #mkFaceButton{position:fixed;left:14px;bottom:14px;z-index:2147483645;width:42px;height:42px;border-radius:50%;padding:0;box-shadow:0 10px 28px rgba(0,0,0,.4)}#mkFacePanel{position:fixed;inset:0;z-index:2147483647;pointer-events:auto;display:none;align-items:center;justify-content:center;background:rgba(0,0,0,.72);padding:16px;box-sizing:border-box;font-family:system-ui}#mkFaceCard{width:min(460px,100%);max-height:94dvh;overflow:auto;background:#0f172a;color:#f8fafc;border:1px solid rgba(245,179,1,.65);border-radius:22px;padding:18px;box-sizing:border-box}#mkFaceCard label{display:block;font-weight:700;margin:12px 0 5px}#mkFaceCard input{width:100%;box-sizing:border-box;pointer-events:auto!important;touch-action:manipulation;-webkit-user-select:text;user-select:text;border:1px solid #475569;background:#020617;color:#fff;border-radius:11px;padding:11px;font-size:16px}#mkFaceVideo{width:100%;aspect-ratio:4/3;object-fit:cover;background:#020617;border-radius:16px;transform:scaleX(-1)}';
 document.head.appendChild(style);
 if(CFG.configOnly)document.body.classList.add('mk-face-config-only');
 var box=$('mkFaceLoginBox')||document.createElement('div');box.id='mkFaceLoginBox';box.innerHTML='<div class="mk-face-or">ou</div>';
 var btn=document.createElement('button');btn.id='mkFaceButton';btn.type='button';btn.onclick=openPanel;box.appendChild(btn);
 var cfg=document.createElement('button');cfg.id='mkFaceConfigLink';cfg.type='button';cfg.textContent='⚙ Cadastrar ou remover rosto';cfg.onclick=openPanel;box.appendChild(cfg);
 if(!box.parentNode)document.body.appendChild(box);if(CFG.configOnly)document.body.appendChild(btn);
 var panel=document.createElement('div');panel.id='mkFacePanel';
 panel.innerHTML='<div id="mkFaceCard" role="dialog" aria-modal="true" aria-label="Reconhecimento facial">'+
  '<div style="display:flex;justify-content:space-between;align-items:center;gap:12px"><h2 style="margin:0;font-size:21px">👤 Reconhecimento facial</h2><button id="mkFaceClose" type="button" aria-label="Fechar" style="background:transparent;color:#fff;border:0;font-size:28px;cursor:pointer">×</button></div>'+
  '<p style="color:#cbd5e1;line-height:1.45">'+esc(SYSTEM_NAME)+': o rosto é opcional e fica cadastrado somente neste aparelho. A senha continua funcionando e as permissões são as do login cadastrado.</p>'+
  '<video id="mkFaceVideo" autoplay muted playsinline></video>'+
  '<p id="mkFaceStatus" style="min-height:42px;color:#fde68a;font-weight:700;line-height:1.4"></p>'+
  '<button id="mkFaceLoginBtn" type="button" style="width:100%;background:#f5b301;color:#111;border:0;border-radius:13px;padding:14px;font:900 16px system-ui;cursor:pointer">Entrar com o rosto</button>'+
  '<label for="mkFaceLabel">Nome da pessoa</label><input id="mkFaceLabel" autocomplete="name" placeholder="Ex.: Claudinho">'+
  '<label for="mkFaceLogin">Login (se o sistema tiver)</label><input id="mkFaceLogin" autocomplete="username" autocapitalize="off" placeholder="Login">'+
  '<label for="mkFacePassword">Senha atual para cadastrar</label><input id="mkFacePassword" type="password" autocomplete="current-password" placeholder="Senha">'+
  '<button id="mkFaceEnroll" type="button" style="width:100%;margin-top:14px;background:#14532d;color:#fff;border:0;border-radius:13px;padding:14px;font:900 16px system-ui;cursor:pointer">Cadastrar rosto neste aparelho</button>'+
  '<div id="mkFaceProfiles" style="margin-top:14px"></div>'+
  '<p style="color:#94a3b8;font-size:13px;line-height:1.45">A foto não é salva nem enviada. Guarde o aparelho bloqueado: reconhecimento facial no navegador é uma facilidade de acesso, não substitui a senha em aparelho compartilhado.</p>'+
 '</div>';
 document.body.appendChild(panel);
 $('mkFaceClose').onclick=closePanel;
 $('mkFaceEnroll').onclick=enroll;
 $('mkFaceLoginBtn').onclick=loginWithFace;
 panel.addEventListener('click',function(e){if(e.target===panel)closePanel()});
 updateButton();
 setInterval(updateButton,900);
 var agendado=false;
 new MutationObserver(function(muts){
  var externo=muts.some(function(m){
   var t=m.target;
   return !(t&&t.closest&&t.closest('#mkFaceLoginBox,#mkFacePanel,#mkFaceToast'));
  });
  if(!externo||agendado)return;
  agendado=true;
  setTimeout(function(){agendado=false;updateButton()},60);
 }).observe(document.body,{childList:true,subtree:true});
}
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',build);else build();
window.MKFaceAuth={open:openPanel,profiles:function(){return profiles().map(function(p){return{id:p.id,label:p.label,login:p.login}})}};
})();
