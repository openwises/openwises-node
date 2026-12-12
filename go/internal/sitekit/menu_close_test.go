package sitekit

import (
	"os/exec"
	"strings"
	"testing"
)

// TestPopoversCloseOnOutsideClick runs the pop-over closing code of
// site-chrome.js under node with a tiny DOM stub: an outside click closes
// an open 延长 ▾ style pop-over (absolute body, not in MENU_SEL), opening
// one closes the other, a nested pop-over keeps its parent open, Esc
// closes, and an accordion (static body) is never closed.
func TestPopoversCloseOnOutsideClick(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	js := ChromeJS()
	i := strings.Index(js, "const MENU_SEL=")
	j := strings.Index(js, "const popBody=")
	k := strings.Index(js, "let menuScrollY")
	if i < 0 || j < 0 || k < j {
		t.Fatal("pop-over block not found in site-chrome.js")
	}
	sel := js[i : strings.Index(js[i:], "\n")+i]
	block := js[j:k]
	harness := `
const listeners={};
const document={addEventListener:(t,f)=>{(listeners[t]=listeners[t]||[]).push(f)},querySelectorAll:q=>{if(q!=='details[open]')throw Error(q);return all.filter(e=>e.tagName==='DETAILS'&&e.open)},documentElement:{}};
const all=[];
class El{constructor(tag,cls,pos,parent){this.tagName=tag;this.cls=cls||'';this.pos=pos||'static';this.children=[];this.parent=parent||null;this._open=false;if(parent)parent.children.push(this);all.push(this)}
 get open(){return this._open} set open(v){const c=this._open!==!!v;this._open=!!v;if(c)(listeners.toggle||[]).forEach(f=>f({target:this}))}
 querySelector(q){const s=this.children.find(c=>c.tagName==='SUMMARY');if(s)s.focus=()=>{};return s}
 contains(o){for(let a=o;a;a=a.parent)if(a===this)return true;return false}
 matches(s){return s.split(',').some(x=>{x=x.trim();const m=/^details\.([\w-]+)$/.exec(x);return m&&this.tagName==='DETAILS'&&this.cls.split(' ').includes(m[1])})}}
const getComputedStyle=e=>({position:e.pos});
` + sel + "\n" + block + `
const fire=(t,e)=>(listeners[t]||[]).forEach(f=>f(e));
const body=new El('BODY');
const mk=(cls,pos,parent)=>{const d=new El('DETAILS',cls,'',parent||body);new El('SUMMARY','','',d);const b=new El('DIV','',pos,d);return [d,b]};
const [ext,extBody]=mk('','absolute');const [rev]=mk('','absolute');const [acc]=mk('ow-fold','static');const [card,cardBody]=mk('ow-nc-menu','absolute');
const [inner]=mk('ow-nc-confirm','static',cardBody);const [pop2]=mk('aw-pop','absolute',extBody);
const out=[];const chk=(n,v)=>{if(!v)out.push(n)};
acc.open=true;ext.open=true;fire('click',{target:extBody});chk('inside click keeps',ext.open);
fire('click',{target:body});chk('outside click closes',!ext.open);chk('accordion stays',acc.open);
ext.open=true;rev.open=true;chk('opening another closes',!ext.open&&rev.open);
ext.open=true;pop2.open=true;chk('nested keeps parent',ext.open&&pop2.open);
fire('keydown',{key:'Escape',preventDefault(){}});chk('esc closes innermost',!pop2.open);
card.open=true;inner.open=true;chk('confirm inside card keeps card',card.open);
fire('click',{target:body});chk('outside closes card',!card.open);
console.log(out.length?'FAIL '+out.join('; '):'OK');
`
	got, err := exec.Command(node, "-e", harness).CombinedOutput()
	if err != nil || strings.TrimSpace(string(got)) != "OK" {
		t.Fatalf("node: %v\n%s", err, got)
	}
}
