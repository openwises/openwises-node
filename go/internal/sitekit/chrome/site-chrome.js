/* OpenWises site chrome script (canonical: shared/ui/chrome/site-chrome.js,
   copied by scripts/build_site_chrome.py). Mounts the one appearance
   button in the header slot [data-ow-nav=theme] on every page (system ->
   light -> dark, storage key ow-color-mode, read back from the older
   wpi-color-mode too; both keys are written so every page's own
   color-mode script agrees) and keeps the language menu label and the
   current-language marks in step with <html lang> (the static website
   switches language in place; every visible language of
   i18n/languages.json). Palettes are retired (owner 2026-11-23: one
   theme control only): a stored palette is cleared and never applied. */
(()=>{'use strict';
const KEY='ow-color-mode',OLD='wpi-color-mode',MODES=['system','light','dark'],root=document.documentElement,media=matchMedia('(prefers-color-scheme: dark)');
const ICONS={light:'<circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M2 12h2m16 0h2M4.9 4.9l1.4 1.4m11.4 11.4 1.4 1.4M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',dark:'<path d="M20.5 13A8.5 8.5 0 0 1 11 3.5 8.5 8.5 0 1 0 20.5 13Z"/>',system:'<rect x="3" y="3" width="18" height="13" rx="2"/><path d="M8 21h8m-4-5v5"/>'};
// Self-hosting notice (2026-12-05): 关闭 hides it for 30 days; applied here,
// before first paint (this script runs in <head>), so nothing shifts.
const NOTICE='ow-selfhost-notice-until';
try{if(+localStorage.getItem(NOTICE)>Date.now())root.setAttribute('data-ow-notice-hidden','')}catch(e){}
document.addEventListener('click',e=>{const b=e.target&&e.target.closest&&e.target.closest('[data-ow-notice-close]');if(!b)return;root.setAttribute('data-ow-notice-hidden','');try{localStorage.setItem(NOTICE,String(Date.now()+30*864e5))}catch(err){}});
// Retired palettes (ow-palette / wpi-palette): forget any stored choice.
try{localStorage.removeItem('ow-palette');localStorage.removeItem('wpi-palette')}catch(e){}
const TEXT={zh:{light:'浅色',dark:'深色',system:'跟随系统',label:'外观',next:'点击切换至'},en:{light:'Light',dark:'Dark',system:'System',label:'Appearance',next:'Switch to'},
vi:{light:'Sáng',dark:'Tối',system:'Theo hệ thống',label:'Giao diện',next:'Chuyển sang'},fr:{light:'Clair',dark:'Sombre',system:'Système',label:'Apparence',next:'Passer à'},
de:{light:'Hell',dark:'Dunkel',system:'System',label:'Darstellung',next:'Wechseln zu'},es:{light:'Claro',dark:'Oscuro',system:'Sistema',label:'Apariencia',next:'Cambiar a'},
id:{light:'Terang',dark:'Gelap',system:'Ikuti sistem',label:'Tampilan',next:'Beralih ke'},th:{light:'สว่าง',dark:'มืด',system:'ตามระบบ',label:'ลักษณะ',next:'สลับเป็น'}};
// Site languages (i18n/languages.json, visible): the label of the language menu.
const LANGWORD={zh:'语言',en:'Language',vi:'Ngôn ngữ',fr:'Langue',de:'Sprache',es:'Idioma',id:'Bahasa',th:'ภาษา'};
let mode='light';
try{const saved=localStorage.getItem(KEY)??localStorage.getItem(OLD);if(MODES.includes(saved))mode=saved}catch(e){}
// The page language code: zh for zh-*, else the primary subtag when it is a site language, else en.
const code=()=>{const l=(root.lang||'').toLowerCase();if(/^zh/.test(l))return'zh';const p=l.split('-')[0];return LANGWORD[p]?p:'en'};
function apply(){
  const scheme=mode==='system'?(media.matches?'dark':'light'):mode;
  // Set the attribute family the page's own stylesheets use (all of them when none is set yet).
  const fams=['ow','openwises','wpi'].filter(f=>root.hasAttribute('data-'+f+'-color-scheme'));
  for(const f of(fams.length?fams:['ow','openwises','wpi'])){root.dataset[f+'ColorMode']=mode;root.dataset[f+'ColorScheme']=scheme;delete root.dataset[f+'Palette']}
  label();
}
function label(){
  const copy=TEXT[code()],next=MODES[(MODES.indexOf(mode)+1)%MODES.length],text=copy.label+': '+copy[mode]+'; '+copy.next+' '+copy[next];
  document.querySelectorAll('[data-ow-nav=theme] .owc-theme-button').forEach(b=>{b.setAttribute('aria-label',text);b.title=text;b.dataset.mode=mode;b.innerHTML='<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">'+ICONS[mode]+'</svg>'});
  const lang=code();
  document.querySelectorAll('[data-ow-nav=lang] summary').forEach(s=>{s.textContent=lang==='zh'?'中文':lang.toUpperCase();s.setAttribute('aria-label',LANGWORD[lang])});
  document.querySelectorAll('.ow-chrome a[data-lang]').forEach(a=>a.setAttribute('aria-current',String(a.dataset.lang===lang)));
}
function mount(){
  document.querySelectorAll('[data-ow-nav=theme]').forEach(slot=>{
    if(slot.querySelector('button'))return;
    const b=document.createElement('button');b.type='button';b.className='owc-theme-button';
    b.addEventListener('click',()=>{mode=MODES[(MODES.indexOf(mode)+1)%MODES.length];try{localStorage.setItem(KEY,mode);localStorage.setItem(OLD,mode)}catch(e){}apply()});
    slot.append(b);
  });
  apply();
  new MutationObserver(label).observe(root,{attributes:true,attributeFilter:['lang']});
}
apply();
media.addEventListener('change',()=>{if(mode==='system')apply()});
addEventListener('storage',e=>{if(e.key===KEY||e.key===OLD){mode=MODES.includes(e.newValue)?e.newValue:'light';apply()}});
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',mount,{once:true});else mount();
// Header and footer menus stay inside the viewport (site check 2026-11-14:
// the language menu opened 50px off the left edge at 768px). Measured when
// a menu opens.
document.addEventListener('toggle',e=>{const d=e.target;if(!d||d.tagName!=='DETAILS'||!d.closest('[data-ow-chrome]'))return;const pop=[...d.children].find(c=>c.tagName!=='SUMMARY');if(!pop)return;pop.style.removeProperty('transform');if(!d.open)return;const r=pop.getBoundingClientRect(),W=document.documentElement.clientWidth,m=8;let dx=0;if(r.left<m)dx=m-r.left;else if(r.right>W-m)dx=Math.max(W-m-r.right,m-r.left);if(dx)pop.style.setProperty('transform','translateX('+Math.round(dx)+'px)','important')},true);
})();
// Times (Kris 2026-11-21): every <time data-ow-time datetime="ISO"> shows
// the viewer's local time by default (「11月21日 10:02」 / "Nov 21, 10:02");
// clicking any time switches every time on the page between local and UTC
// (「11月21日 02:02 UTC」), remembered per browser (ow-time-mode); hover shows
// the other form. Pages add markup only; window.owTime.render(root)
// redraws times added later. Server text stays as the no-script fallback.
(()=>{'use strict';
const KEY='ow-time-mode';
const mode=()=>{try{return localStorage.getItem(KEY)==='utc'?'utc':'local'}catch(e){return 'local'}};
const save=m=>{try{localStorage.setItem(KEY,m)}catch(e){}};
const p2=n=>(n<10?'0':'')+n;
const MON=['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
function fmt(d,utc,en,lang){
  const y=utc?d.getUTCFullYear():d.getFullYear(),mo=utc?d.getUTCMonth():d.getMonth(),da=utc?d.getUTCDate():d.getDate(),h=utc?d.getUTCHours():d.getHours(),mi=utc?d.getUTCMinutes():d.getMinutes();
  const now=new Date(),thisYear=y===(utc?now.getUTCFullYear():now.getFullYear());
  // Other site languages (-ds2): the browser's own month names and order.
  if(!en&&lang&&!lang.startsWith('zh')){try{const o={month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',hourCycle:'h23'};if(!thisYear)o.year='numeric';if(utc)o.timeZone='UTC';const t=new Intl.DateTimeFormat(lang,o).format(d);return utc?t+' UTC':t}catch(e){}}
  let s=en?MON[mo]+' '+da+(thisYear?'':', '+y)+', '+p2(h)+':'+p2(mi):(thisYear?'':y+'年')+(mo+1)+'月'+da+'日 '+p2(h)+':'+p2(mi);
  return utc?s+' UTC':s;
}
function render(root){
  const lang=(document.documentElement.lang||'').toLowerCase(),m=mode(),en=lang.startsWith('en');
  (root||document).querySelectorAll('time[data-ow-time]').forEach(t=>{
    const d=new Date(t.getAttribute('datetime')||'');if(isNaN(d))return;
    if(t.getAttribute('data-ow-time-fmt')==='hm'){try{t.textContent=new Intl.DateTimeFormat(lang.startsWith('zh')?'zh-CN':(lang||'en'),{hour:'2-digit',minute:'2-digit',hourCycle:'h23'}).format(d)}catch(e){}return}
    t.textContent=fmt(d,m==='utc',en,lang);t.title=fmt(d,m!=='utc',en,lang);
    if(!t.hasAttribute('tabindex'))t.tabIndex=0;t.setAttribute('role','button');
  });
}
function flip(e){const t=e.target.closest&&e.target.closest('time[data-ow-time]');if(!t)return;if(e.type==='keydown'&&e.key!=='Enter'&&e.key!==' ')return;e.preventDefault();save(mode()==='utc'?'local':'utc');render();}
document.addEventListener('click',flip);document.addEventListener('keydown',flip);
window.owTime={render:render};
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',()=>render(),{once:true});else render();
})();
// Masked e-mail (-15c1, Kris): an account without a display name is shown
// to its owner as h***@o***.com (server text, so no-JS stays masked). Every
// [data-ow-email] reveals the address while a mouse or pen is over it or
// after a tap / click, and masks it again when the pointer leaves or on
// the next tap elsewhere.
(()=>{'use strict';
const SEL='[data-ow-email]';
const at=t=>t&&t.closest?t.closest(SEL):null;
const show=(el,on)=>{const v=on?el.getAttribute('data-ow-email'):el.getAttribute('data-ow-masked');if(v!==null&&el.textContent!==v)el.textContent=v;el.dataset.owShown=on?'1':'0'};
const hideAll=keep=>document.querySelectorAll(SEL).forEach(el=>{if(el!==keep&&el.dataset.owShown==='1')show(el,false)});
document.addEventListener('pointerover',e=>{if(e.pointerType==='touch')return;const el=at(e.target);if(el)show(el,true)});
document.addEventListener('pointerout',e=>{if(e.pointerType==='touch')return;const el=at(e.target);if(el&&!(e.relatedTarget&&el.contains(e.relatedTarget)))show(el,false)});
document.addEventListener('click',e=>{const el=at(e.target);hideAll(el);if(el)show(el,true)},true);
// Phone menu (2026-11-28): mounts the ☰ button, which opens and closes the nav panel; Escape and a
// click outside close it.
const menus=()=>document.querySelectorAll('header.ow-chrome[data-ow-chrome="header"]').forEach(h=>{
const nav=h.querySelector('.owc-nav');if(!nav||h.querySelector('.owc-menu-btn'))return;
const b=document.createElement('button');b.type='button';b.className='owc-menu-btn';b.textContent='☰';
b.setAttribute('aria-label',(document.documentElement.lang||'').startsWith('zh')?'菜单':'Menu');
if(nav.id)b.setAttribute('aria-controls',nav.id);b.setAttribute('aria-expanded','false');nav.before(b);h.setAttribute('data-owc-js','');
const set=o=>{if(o)h.setAttribute('data-owc-open','');else h.removeAttribute('data-owc-open');b.setAttribute('aria-expanded',o?'true':'false')};
b.addEventListener('click',e=>{e.stopPropagation();set(!h.hasAttribute('data-owc-open'))});
document.addEventListener('click',e=>{if(!h.contains(e.target))set(false)});
document.addEventListener('keydown',e=>{if(e.key==='Escape')set(false)});
});
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',menus,{once:true});else menus();
// One menu component for every popup menu (2026-11-29, Kris): a <details>
// menu closes on an outside click, Esc, picking an item, scrolling the
// page, opening another menu and pressing the trigger again; focus returns
// to the trigger; aria-expanded, role=menu / menuitem and arrow keys.
// Menus: details[data-ow-menu] plus the existing seat, node-card, account
// and language menus.
const MENU_SEL='details[data-ow-menu],details.seat-more,details.ow-nc-menu,.owc-account details,details.owc-lang,details.site-language-menu';
const menuItems=d=>Array.prototype.filter.call(d.querySelectorAll('a[href],button:not([disabled]),[role=menuitem]'),e=>!d.querySelector(':scope>summary').contains(e));
const menuInit=d=>{if(d.dataset.owMenuReady)return;d.dataset.owMenuReady='1';const s=d.querySelector(':scope>summary');if(!s)return;s.setAttribute('aria-haspopup','menu');s.setAttribute('aria-expanded',d.open?'true':'false');
const body=Array.prototype.find.call(d.children,c=>c!==s);if(body&&!body.hasAttribute('role'))body.setAttribute('role','menu');menuItems(d).forEach(i=>{if(!i.closest('form')||i.tagName==='BUTTON')i.setAttribute('role','menuitem')});
d.addEventListener('toggle',()=>{s.setAttribute('aria-expanded',d.open?'true':'false');if(d.open)document.querySelectorAll(MENU_SEL).forEach(o=>{if(o!==d&&o.open&&!o.contains(d))o.open=false})});
d.addEventListener('keydown',e=>{if(!d.open)return;const items=menuItems(d);const i=items.indexOf(document.activeElement);
if(e.key==='Escape'){e.preventDefault();d.open=false;s.focus()}else if(e.key==='ArrowDown'){e.preventDefault();(items[i+1]||items[0])&&(items[i+1]||items[0]).focus()}else if(e.key==='ArrowUp'){e.preventDefault();(items[i-1]||items[items.length-1])&&(items[i-1]||items[items.length-1]).focus()}});
d.addEventListener('click',e=>{const it=e.target.closest('a[href],button[type=submit],[role=menuitem]');if(it&&d.contains(it)&&!s.contains(it)&&!it.closest('details:not([data-ow-menu]) details')){setTimeout(()=>{d.open=false},0)}})};
const menusAll=()=>document.querySelectorAll(MENU_SEL).forEach(menuInit);
// Every other dropdown or pop-over (Kris 12-05, e.g. 手动分享席位 延长 ▾,
// admin .aw-pop): an open <details> whose body is positioned absolute or
// fixed behaves like a menu for closing: outside click, Esc, and opening
// one closes the others (its ancestors stay open). Accordions (static
// bodies) are left alone.
const popBody=d=>Array.prototype.find.call(d.children,c=>c.tagName!=='SUMMARY');
const isPop=d=>{if(d.matches(MENU_SEL))return true;const b=popBody(d);if(!b)return false;const p=getComputedStyle(b).position;return p==='absolute'||p==='fixed'};
const openPops=()=>Array.prototype.filter.call(document.querySelectorAll('details[open]'),isPop);
const closeMenus=keep=>openPops().forEach(d=>{if(!(keep&&d.contains(keep)))d.open=false});
document.addEventListener('toggle',e=>{const d=e.target;if(!d||d.tagName!=='DETAILS'||!d.open||!isPop(d))return;openPops().forEach(o=>{if(o!==d&&!o.contains(d))o.open=false})},true);
document.addEventListener('click',e=>{closeMenus(e.target)},true);
document.addEventListener('keydown',e=>{if(e.key==='Escape'){const o=openPops().pop();if(o){o.open=false;const s=o.querySelector(':scope>summary');if(s)s.focus()}}});
const SCROLL_MENU_SEL='.owc-account details,details.owc-lang,details.site-language-menu';let menuScrollY=null;addEventListener('scroll',()=>{const q=SCROLL_MENU_SEL.split(',').map(x=>x+'[open]').join(',');const o=document.querySelector(q);if(!o){menuScrollY=null;return}if(menuScrollY===null){menuScrollY=window.scrollY;return}if(Math.abs(window.scrollY-menuScrollY)>24){document.querySelectorAll(q).forEach(d=>{d.open=false});menuScrollY=null}},{passive:true});
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',menusAll,{once:true});else menusAll();
new MutationObserver(menusAll).observe(document.documentElement,{childList:true,subtree:true});
})();

// ds2 review (Kris): when the header nav wraps, no row starts with a "|"
// separator: the first item of each row gets .owc-rowstart (its ::before
// separator is hidden). Re-run on resize and after fonts load.
(function(){
  if(typeof document==='undefined'||!document.querySelectorAll)return;
  function mark(){
    document.querySelectorAll('.owc-nav').forEach(function(nav){
      var items=[];Array.prototype.forEach.call(nav.children,function(c){if(c.classList&&c.classList.contains('owc-account')){Array.prototype.forEach.call(c.children,function(x){items.push(x)})}else{items.push(c)}});
      var top=null;items.forEach(function(it){if(!it.getBoundingClientRect)return;it.classList.remove('owc-rowstart');var r=it.getBoundingClientRect();if(!r.width)return;if(top===null||r.top>top+4){if(top!==null)it.classList.add('owc-rowstart');top=r.top}});
    });
  }
  var t=null;function later(){clearTimeout(t);t=setTimeout(mark,60)}
  if(typeof addEventListener==='function')addEventListener('resize',later);
  if(document.readyState==='loading'&&document.addEventListener)document.addEventListener('DOMContentLoaded',mark,{once:true});else mark();
  if(document.fonts&&document.fonts.ready)document.fonts.ready.then(mark);
})();
