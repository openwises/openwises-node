/* OpenWises site chrome script (node copy of shared/ui/chrome/site-chrome.js).
   Mounts the one appearance button in the header slot [data-ow-nav=theme]
   on every page (system -> light -> dark, storage key ow-color-mode, read
   back from the older wpi-color-mode too; both keys are written so every
   page's own color-mode script agrees) and keeps the language menu label
   and the current-language marks in step with <html lang> (the static
   website switches language in place). Palettes are retired (owner
   2026-11-23: one theme control only): a stored palette is cleared and
   never applied. */
(()=>{'use strict';
const KEY='ow-color-mode',OLD='wpi-color-mode',MODES=['system','light','dark'],root=document.documentElement,media=matchMedia('(prefers-color-scheme: dark)');
// Self-hosting notice (2026-12-05): 关闭 hides it for 30 days; applied here,
// before first paint (this script runs in <head>), so nothing shifts.
const NOTICE='ow-selfhost-notice-until';
try{if(+localStorage.getItem(NOTICE)>Date.now())root.setAttribute('data-ow-notice-hidden','')}catch(e){}
document.addEventListener('click',e=>{const b=e.target&&e.target.closest&&e.target.closest('[data-ow-notice-close]');if(!b)return;root.setAttribute('data-ow-notice-hidden','');try{localStorage.setItem(NOTICE,String(Date.now()+30*864e5))}catch(err){}});

const ICONS={light:'<circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M2 12h2m16 0h2M4.9 4.9l1.4 1.4m11.4 11.4 1.4 1.4M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',dark:'<path d="M20.5 13A8.5 8.5 0 0 1 11 3.5 8.5 8.5 0 1 0 20.5 13Z"/>',system:'<rect x="3" y="3" width="18" height="13" rx="2"/><path d="M8 21h8m-4-5v5"/>'};
// Retired palettes (ow-palette / wpi-palette): forget any stored choice.
try{localStorage.removeItem('ow-palette');localStorage.removeItem('wpi-palette')}catch(e){}
const TEXT={zh:{light:'浅色',dark:'深色',system:'跟随系统',label:'外观',next:'点击切换至'},en:{light:'Light',dark:'Dark',system:'System',label:'Appearance',next:'Switch to'}};
let mode='light';
try{const saved=localStorage.getItem(KEY)??localStorage.getItem(OLD);if(MODES.includes(saved))mode=saved}catch(e){}
const isEn=()=>/^en/i.test(root.lang||'');
function apply(){
  const scheme=mode==='system'?(media.matches?'dark':'light'):mode;
  // Set the attribute family the page's own stylesheets use (all of them when none is set yet).
  const fams=['ow','openwises','wpi'].filter(f=>root.hasAttribute('data-'+f+'-color-scheme'));
  for(const f of(fams.length?fams:['ow','openwises','wpi'])){root.dataset[f+'ColorMode']=mode;root.dataset[f+'ColorScheme']=scheme;delete root.dataset[f+'Palette']}
  label();
}
function label(){
  const copy=TEXT[isEn()?'en':'zh'],next=MODES[(MODES.indexOf(mode)+1)%MODES.length],text=copy.label+': '+copy[mode]+'; '+copy.next+' '+copy[next];
  document.querySelectorAll('[data-ow-nav=theme] .owc-theme-button').forEach(b=>{b.setAttribute('aria-label',text);b.title=text;b.dataset.mode=mode;b.innerHTML='<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">'+ICONS[mode]+'</svg>'});
  const lang=isEn()?'en':'zh';
  document.querySelectorAll('[data-ow-nav=lang] summary').forEach(s=>{s.textContent=lang==='en'?'EN':'中文';s.setAttribute('aria-label',lang==='en'?'Language':'语言')});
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
// Header menus stay inside the viewport (site check 2026-11-14: the language
// menu opened 50px off the left edge at 768px). Measured when a menu opens.
document.addEventListener('toggle',e=>{const d=e.target;if(!d||d.tagName!=='DETAILS'||!d.closest('[data-ow-chrome=header]'))return;const pop=[...d.children].find(c=>c.tagName!=='SUMMARY');if(!pop)return;pop.style.removeProperty('transform');if(!d.open)return;const r=pop.getBoundingClientRect(),W=document.documentElement.clientWidth,m=8;let dx=0;if(r.left<m)dx=m-r.left;else if(r.right>W-m)dx=Math.max(W-m-r.right,m-r.left);if(dx)pop.style.setProperty('transform','translateX('+Math.round(dx)+'px)','important')},true);
})();
