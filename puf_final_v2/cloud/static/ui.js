/* Shared helpers: top bar (brand, nav, TLS chip, theme), toasts, click-to-copy. */
(function(){
  const LOCK='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>';
  const OPEN='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V8a4 4 0 0 1 7.5-2"/></svg>';
  const LOGO='<svg viewBox="0 0 32 32"><rect width="32" height="32" rx="8" fill="var(--ac)"/><g fill="none" stroke="#fff" stroke-width="1.8" stroke-linecap="round"><rect x="9" y="9" width="14" height="14" rx="2"/><path d="M13 9V6M19 9V6M13 26v-3M19 26v-3M9 13H6M9 19H6M26 13h-3M26 19h-3"/></g><circle cx="16" cy="16" r="2.6" fill="#fff"/></svg>';
  const NAV=[['/','Control center'],['/puf','PUF lab'],['/attacks','Attack demo']];

  window.UI={
    toast(msg,kind){
      let box=document.getElementById('toasts');
      if(!box){box=document.createElement('div');box.id='toasts';box.setAttribute('role','status');document.body.appendChild(box)}
      const t=document.createElement('div');t.className='toast'+(kind?' '+kind:'');t.textContent=msg;box.appendChild(t);
      setTimeout(()=>{t.style.opacity='0';t.style.transition='opacity .3s';setTimeout(()=>t.remove(),320)},kind==='bad'?6000:3200)},
    theme(){try{return localStorage.getItem('theme')||''}catch(_){return''}},
    setTheme(v){try{v?localStorage.setItem('theme',v):localStorage.removeItem('theme')}catch(_){}
      if(v)document.documentElement.dataset.theme=v;else delete document.documentElement.dataset.theme}
  };
  UI.setTheme(UI.theme());

  const host=document.getElementById('topbar');
  if(host){
    const here=location.pathname.startsWith('/puf')?'/puf':(location.pathname.startsWith('/attacks')?'/attacks':(location.pathname==='/'?'/':''));
    const secure=location.protocol==='https:';
    host.className='topbar';
    host.innerHTML=`<div class="in"><a class="brand" href="/">${LOGO}<span>PUF Auth<small>SRAM-PUF device authentication</small></span></a>
      <nav class="nav">${NAV.map(([h,t])=>`<a href="${h}" class="${h===here?'on':''}">${t}</a>`).join('')}</nav><span class="grow"></span>
      <span class="chip ${secure?'good':'bad'}" title="${secure?'Traffic between this browser and the cloud is encrypted (TLS).':'This page was loaded over plain HTTP: nothing is encrypted.'}">${secure?LOCK:OPEN}${secure?'HTTPS · encrypted':'HTTP · not encrypted'}</span>
      ${secure?'<a class="btn iconbtn" id="cadl" href="/ca.crt" title="Install this certificate authority once to remove the browser warning">CA certificate</a>':''}
      <button class="iconbtn" id="themebtn" title="Switch light / dark" aria-label="Switch light or dark theme"><svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="display:block"><circle cx="12" cy="12" r="9"/><path d="M12 3v18" /><path d="M12 3a9 9 0 0 1 0 18z" fill="currentColor"/></svg></button></div>`;
    document.getElementById('themebtn').onclick=()=>{
      const root=document.documentElement;
      const dark=root.dataset.theme==='dark'||(!root.dataset.theme&&window.matchMedia('(prefers-color-scheme: dark)').matches);
      UI.setTheme(dark?'light':'dark');window.dispatchEvent(new Event('resize'))};
  }

  // click any .copyable element to copy its text
  document.addEventListener('click',e=>{
    const el=e.target.closest('.copyable');if(!el)return;
    const text=el.dataset.copy||el.textContent.trim();if(!text||text==='–')return;
    (navigator.clipboard?navigator.clipboard.writeText(text):Promise.reject()).then(()=>UI.toast('Copied to clipboard'),()=>{
      const r=document.createRange();r.selectNodeContents(el);const s=getSelection();s.removeAllRanges();s.addRange(r);UI.toast('Selected: press Ctrl+C')})});
})();
