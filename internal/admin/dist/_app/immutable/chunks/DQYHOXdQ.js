var en=Object.defineProperty;var Lr=t=>{throw TypeError(t)};var tn=(t,e,r)=>e in t?en(t,e,{enumerable:!0,configurable:!0,writable:!0,value:r}):t[e]=r;var he=(t,e,r)=>tn(t,typeof e!="symbol"?e+"":e,r),rn=(t,e,r)=>e.has(t)||Lr("Cannot "+r);var P=(t,e,r)=>(rn(t,e,"read from private field"),r?r.call(t):e.get(t)),ee=(t,e,r)=>e.has(t)?Lr("Cannot add the same private member more than once"):e instanceof WeakSet?e.add(t):e.set(t,r);import"./63XMxat9.js";import{F as yr,ad as aa,a4 as Yt,a5 as _r,aO as na,G as K,ag as Xe,aN as sa,H as Jt,k as l,ae as an,aP as nn,af as zr,ah as De,a8 as sn,ac as on,aJ as oa,ab as Ie,aK as ln,aL as cn,aQ as dn,aR as Ir,aa as ct,a1 as pe,a9 as pt,aS as un,aC as fn,aT as $r,aU as wr,aV as vn,aW as hn,T as pn,aw as Dr,aX as gn,av as qr,W as vt,a7 as ia,aY as lr,aZ as la,a0 as ca,a_ as da,a6 as gt,a$ as bn,b0 as mn,b1 as yn,a2 as _n,a3 as $n,aM as wn,b2 as ua,a as g,b3 as xn,b4 as kn,b5 as En,b6 as An,b7 as Sn,am as Nn,ap as fa,b8 as Tn,b9 as va,q as ha,ba as Ur,bb as pa,bc as qe,bd as Xt,be as xr,bf as Mn,bg as Rr,bh as Cn,bi as Pn,bj as On,bk as ga,bl as Qt,bm as Ln,bn as zn,bo as In,bp as ba,bq as Pe,br as Dn,bs as qn,bt as er,bu as Un,bv as Rn,bw as vr,bx as ma,by as Hn,V as Te,bz as Vn,bA as Fn,bB as Kn,m as Y,e as Dt,bC as jn,bD as Bn,bE as Wn,bF as Gn,bG as Yn,bH as Jn,bI as ya,L as _a,I as bt,al as $a,bJ as Qn,aj as Zn,U as Xn,J as tt,bK as Hr,bL as es,bM as Ge,aB as ts,g as L,l as h,h as kr,bN as rs,p as qt,b as Ut,C as as,n as _,y as q,f as O,s as $,u as y,z as ke,D as ns,j as Wt,K as wa,o as Q,t as se,d as Z,c as j,r as Ye}from"./DFo4zbkH.js";import{B as xa,l as U,p as Me,b as V,i as ne,c as hr,d as Vr,a as ss,s as os}from"./B-wqHRd8.js";import{s as is,g as Je}from"./CLNwyaNX.js";const ls=!0;function pr(t,e,...r){var a=new xa(t);yr(()=>{const n=e()??null;a.ensure(n,n&&(o=>n(o,...r)))},aa)}function ka(t){var e,r,a="";if(typeof t=="string"||typeof t=="number")a+=t;else if(typeof t=="object")if(Array.isArray(t)){var n=t.length;for(e=0;e<n;e++)t[e]&&(r=ka(t[e]))&&(a&&(a+=" "),a+=r)}else for(r in t)t[r]&&(a&&(a+=" "),a+=r);return a}function cs(){for(var t,e,r=0,a="",n=arguments.length;r<n;r++)(t=arguments[r])&&(e=ka(t))&&(a&&(a+=" "),a+=e);return a}function ds(t){return typeof t=="object"?cs(t):t??""}const Fr=[...` 	
\r\f \v\uFEFF`];function us(t,e,r){var a=t==null?"":""+t;if(r){for(var n of Object.keys(r))if(r[n])a=a?a+" "+n:n;else if(a.length)for(var o=n.length,s=0;(s=a.indexOf(n,s))>=0;){var i=s+o;(s===0||Fr.includes(a[s-1]))&&(i===a.length||Fr.includes(a[i]))?a=(s===0?"":a.substring(0,s))+a.substring(i+1):s=i}}return a===""?null:a}function Kr(t,e=!1){var r=e?" !important;":";",a="";for(var n of Object.keys(t)){var o=t[n];o!=null&&o!==""&&(a+=" "+n+": "+o+r)}return a}function cr(t){return t[0]!=="-"||t[1]!=="-"?t.toLowerCase():t}function fs(t,e){if(e){var r="",a,n;if(Array.isArray(e)?(a=e[0],n=e[1]):a=e,t){t=String(t).replaceAll(/\/\*.*?\*\//g,"").trim();var o=!1,s=0,i=!1,d=[];a&&d.push(...Object.keys(a).map(cr)),n&&d.push(...Object.keys(n).map(cr));var f=0,c=-1;const m=t.length;for(var w=0;w<m;w++){var p=t[w];if(i?p==="/"&&t[w-1]==="*"&&(i=!1):o?o===p&&(o=!1):p==="/"&&t[w+1]==="*"?i=!0:p==='"'||p==="'"?o=p:p==="("?s++:p===")"&&s--,!i&&o===!1&&s===0){if(p===":"&&c===-1)c=w;else if(p===";"||w===m-1){if(c!==-1){var k=cr(t.substring(f,c).trim());if(!d.includes(k)){p!==";"&&w++;var E=t.substring(f,w).trim();r+=" "+E+";"}}f=w+1,c=-1}}}}return a&&(r+=Kr(a)),n&&(r+=Kr(n,!0)),r=r.trim(),r===""?null:r}return t==null?null:String(t)}function vs(t,e){return e}function hs(t,e,r){for(var a=[],n=e.length,o,s=0;s<n;s++){let c=e[s];ia(c,()=>{if(o){if(o.pending.delete(c),o.done.add(c),o.pending.size===0){var w=t.outrogroups;gr(t,wr(o.done)),w.delete(o),w.size===0&&(t.outrogroups=null)}}else a.push(c)},!1)}if(a.length===n){var i=r!==null&&t.pending.size===0;if(i){var d=r,f=mn(d);yn(f),Yt(f,d),t.items.clear()}gr(t,e,!i)}else{o={pending:new Set(e),done:new Set(a)};for(const c of a)o.pending.delete(c);(t.outrogroups??(t.outrogroups=new Set)).add(o)}}function Ea(t){var e=new Set;for(const r of t.pending.values())for(const a of r)e.add(t.items.get(a).e);return e}function gr(t,e,r=!0){for(var a=t.pending.size>0?Ea(t):void 0,n=0;n<e.length;n++){var o=e[n];if(a!=null&&a.has(o)){o.f|=pe;const s=_n();$n(o,s),vt(o),o!==t.effect.last&&(ye(t,o.prev,o.next),ye(t,t.effect.last,o),ye(t,o,null))}else gt(e[n],r)}}function ps(t,e){if(t.outrogroups!==null){for(const r of t.outrogroups)if(r.pending.has(e)||r.done.has(e))return!0}return!1}var jr=new WeakMap,Br={};function Wr(){var t=jr.get(Br);if(t)return t;var e=_r();return jr.set(Br,e),e}function Qe(t,e,r,a,n,o=null){var s=t,i=new Map,d=(e&na)!==0;if(d){var f=t;s=K?Xe(sa(f)):Yt(f,_r())}K&&Jt();var c=null,w=fn(()=>{var A=r();return $r(A)?A:A==null?[]:wr(A)}),p=new Map,k=0;function E(A){if((N.effect.f&qr)===0){try{if(N.pending.delete(A),k===1)return;var x=l(w);N.fallback=c,gs(N,x,s,e,a),c!==null&&(x.length===0?(c.f&pe)===0?vt(c):(c.f^=pe,dt(c,null,s)):ia(c,()=>{c=null}))}finally{}v()}}function m(A){N.pending.delete(A),(N.effect.f&qr)===0&&v()}function v(){for(var A,x=N.effect.last;x!==null;){var B=x.prev;if((x.f&da)!==0&&x!==c){if((x.f&pe)===0)break;A??(A=Ea(N)),!A.has(x)&&!ps(N,x)&&gt(x)}x=B}}var b=yr(()=>{var A=++k===1,x=l(w),B=x.length;let T=!1;if(K){var M=an(s)===nn;M!==(B===0)&&(s=zr(),Xe(s),De(!1),T=!0)}for(var R=new Set,I=ct,D=sn()||on,oe=0;oe<B;oe+=1){K&&oa(Ie)===ln&&cn(Ie)===dn&&(s=Ie,T=!0,De(!1));var W=x[oe],J=a(W,oe),te=A?null:i.get(J);te?(te.v&&Ir(te.v,W),te.i&&Ir(te.i,oe),D&&I.unskip_effect(te.e)):(te=bs(i,A?s:Wr(),W,J,oe,n,e,r),A||(te.e.f|=pe),D&&I.unskip_new_effect(te.e),i.set(J,te)),R.add(J)}if(B===0&&o&&!c&&(A?c=pt(()=>o(s)):(c=pt(()=>o(Wr())),c.f|=pe,D&&I.unskip_new_effect(c))),D&&c!==null&&(B===0?I.unskip_effect(c):I.skip_effect(c)),B>R.size&&un(),K&&B>0&&Xe(zr()),!A||D){if(p.set(I,R),D){if(i.size!==R.size)for(const[_e,Oe]of i)R.has(_e)||I.skip_effect(Oe.e);I.oncommit(E),I.ondiscard(m)}else if(E(I),I!==null&&I.has_skipped_branches){for(const _e of R){var Ae=i.get(_e);Ae!==void 0&&I.unskip_effect(Ae.e)}B===0&&c!==null&&I.unskip_effect(c)}}T&&De(!0),l(w)}),N={effect:b,flags:e,items:i,pending:p,outrogroups:null,fallback:c};K&&(s=Ie)}function ot(t){for(;t!==null&&(t.f&da)===0;)t=t.next;return t}function gs(t,e,r,a,n){var oe,W,J,te,Ae,_e,Oe,Ht,Le,Ue,Re,Vt;var o=(a&bn)!==0,s=e.length,i=t.items,d=ot(t.effect.first),f,c=null,w,p=[],k=[],E,m,v,b;if(o)for(b=0;b<s;b+=1)E=e[b],m=n(E,b),v=i.get(m).e,(v.f&pe)===0&&((W=(oe=v.nodes)==null?void 0:oe.a)==null||W.measure(),(w??(w=new Set)).add(v));for(b=0;b<s;b+=1){if(E=e[b],m=n(E,b),v=i.get(m).e,t.outrogroups!==null)for(const ge of t.outrogroups)ge.pending.delete(v),ge.done.delete(v);if((v.f&lr)!==0&&(vt(v),o&&((te=(J=v.nodes)==null?void 0:J.a)==null||te.unfix(),(w??(w=new Set)).delete(v))),(v.f&pe)!==0)if(v.f^=pe,o&&((_e=(Ae=v.nodes)==null?void 0:Ae.a)==null||_e.unfix()),v===d)dt(v,null,r),vt(v);else{var N=c?c.next:d;v===t.effect.last&&(t.effect.last=v.prev),v.prev&&(v.prev.next=v.next),v.next&&(v.next.prev=v.prev),ye(t,c,v),ye(t,v,N),dt(v,N,r),vt(v),c=v,p=[],k=[],d=ot(c.next);continue}if(v!==d){if(f!==void 0&&f.has(v)){if(p.length<k.length){var A=k[0],x;c=A.prev;var B=p[0],T=p[p.length-1];for(x=0;x<p.length;x+=1)dt(p[x],A,r);for(x=0;x<k.length;x+=1)f.delete(k[x]);ye(t,B.prev,T.next),ye(t,c,B),ye(t,T,A),d=A,c=T,b-=1,p=[],k=[]}else f.delete(v),dt(v,d,r),ye(t,v.prev,v.next),ye(t,v,c===null?t.effect.first:c.next),ye(t,c,v),c=v;continue}for(p=[],k=[];d!==null&&d!==v;)(f??(f=new Set)).add(d),k.push(d),d=ot(d.next);if(d===null)continue}(v.f&pe)===0&&p.push(v),c=v,d=ot(v.next)}if(t.outrogroups!==null){for(const ge of t.outrogroups)ge.pending.size===0&&(gr(t,wr(ge.done)),(Oe=t.outrogroups)==null||Oe.delete(ge));t.outrogroups.size===0&&(t.outrogroups=null)}if(d!==null||f!==void 0){var M=[];if(f!==void 0)for(v of f)(v.f&lr)===0&&M.push(v);for(;d!==null;)(d.f&(lr|pe))===0&&d!==t.fallback&&M.push(d),d=ot(d.next);var R=M.length;if(R>0){var I=(a&na)!==0&&s===0?r:null;if(o){for(b=0;b<R;b+=1){var D=(Ht=M[b].nodes)==null?void 0:Ht.a;D==null||D.measure(),D==null||D.capture_size()}for(b=0;b<R;b+=1)(Ue=(Le=M[b].nodes)==null?void 0:Le.a)==null||Ue.set_position();for(b=0;b<R;b+=1)(Vt=(Re=M[b].nodes)==null?void 0:Re.a)==null||Vt.set_transform()}hs(t,M,I)}}o&&la(()=>{var ge,He;if(w!==void 0)for(v of w)(He=(ge=v.nodes)==null?void 0:ge.a)==null||He.apply()})}function bs(t,e,r,a,n,o,s,i){var d=(s&vn)!==0?(s&hn)===0?pn(r,!1,!1):Dr(r):null,f=(s&gn)!==0?Dr(n):null;return{v:d,i:f,e:pt(()=>(o(e,d??r,f??n,i),()=>{t.delete(a)}))}}function dt(t,e,r){if(t.nodes)for(var a=t.nodes.start,n=t.nodes.end,o=e&&(e.f&pe)===0?e.nodes.start:r;a!==null;){var s=wn(a);if(ca(o,a),a===n)return;a=s}}function ye(t,e,r){e===null?t.effect.first=r:e.next=r,r===null?t.effect.last=e:r.prev=e}function H(t,e,r,a,n,o){var d,f;if(K&&Jt(),(d=e.$$host)!=null&&d.$$shadowRoot){const c=ua("slot");g(t,c);return}var s=(f=e.$$slots)==null?void 0:f[r],i=!1;s===!0&&(s=e.children,i=!0),s===void 0||s(t,i?()=>a:a)}function ms(t,e,r,a,n,o){let s=K;K&&Jt();var i=null;K&&oa(Ie)===xn&&(i=Ie,Jt());var d=K?Ie:t,f=new xa(d,!1);yr(()=>{const c=e()||null;var w=Tn;if(c===null){f.ensure(null,null);return}return f.ensure(c,p=>{if(c){var k=K;if(i=K?i:ua(c,w),kn(i,i),a){var E=null;K&&En(c)&&Yt(i,E=An(""));var m=K?sa(i):Yt(i,_r());K&&(m===null?De(!1):Xe(m)),a(i,m),E&&Sn(i,E)}Nn.nodes.end=i,k||ca(p,i)}K&&Xe(p)}),()=>{}},aa),fa(()=>{}),s&&(De(!0),Xe(d))}function ys(t,e){var r=void 0,a;va(()=>{r!==(r=e())&&(a&&(gt(a),a=null),r&&(a=pt(()=>{ha(()=>r(t))})))})}function Rt(t,e,r,a,n,o){var s=t[Ur];if(K||s!==r||s===void 0||pa){var i=us(r,a,o);(!K||i!==Xt(t,"class"))&&(i==null?qe(t,"class"):e?t.className=i:xr(t,"class",i)),t[Ur]=r}else if(o&&n!==o)for(var d in o){var f=!!o[d];(n==null||f!==!!n[d])&&Mn(t,d,f)}return o}function dr(t,e={},r,a){for(var n in r){var o=r[n];e[n]!==o&&(r[n]==null?Pn(t,n):On(t,n,o,a))}}function ut(t,e,r,a){var n=t[Rr];if(K||n!==e||pa){var o=fs(e,a);(!K||o!==Xt(t,"style"))&&(o==null?qe(t,"style"):Cn(t,o)),t[Rr]=e}else a&&(Array.isArray(a)?(dr(t,r==null?void 0:r[0],a[0]),dr(t,r==null?void 0:r[1],a[1],"important")):dr(t,r,a));return a}function Aa(t,e){e?Qt(t,"selected")||xr(t,"selected",""):qe(t,"selected")}function Gr(t,e){var r=!("__defaultValue"in t);!r&&t.__defaultValue===e||(t.__defaultValue=e,Sa(t,!r||"__value"in t))}function Sa(t,e){var r=t.__defaultValue,a=t.multiple,n=a?r??[]:null;if(!(a&&!$r(n))){var o=t.selectedIndex,s=e&&a?new Set(t.selectedOptions):null;for(var i of t.options){var d=mr(i);Aa(i,a?n.includes(d):ga(d,r))}if(e)if(s!==null)for(i of t.options){var f=s.has(i);i.selected!==f&&(i.selected=f)}else t.selectedIndex!==o&&(t.selectedIndex=o)}}function br(t,e,r=!1){if(t.multiple){if(e==null)return;if(!$r(e))return Ln();for(var a of t.options)a.selected=e.includes(mr(a));return}for(a of t.options){var n=mr(a);if(ga(n,e)){a.selected=!0;return}}(!r||e!==void 0)&&(t.selectedIndex=-1)}function _s(t){var e=new MutationObserver(r=>{r.every($s)||("__defaultValue"in t&&Sa(t,!1),"__value"in t&&br(t,t.__value))});e.observe(t,{childList:!0,subtree:!0,attributes:!0,attributeFilter:["value"]}),fa(()=>{e.disconnect()})}function mr(t){return"__value"in t?t.__value:t.value}function $s(t){if(t.target.closest("selectedcontent")!==null)return!0;if(t.type==="childList"){var e=[...t.addedNodes,...t.removedNodes];return e.length>0&&e.every(r=>r.nodeName==="SELECTEDCONTENT")}return!1}const it=Symbol("class"),lt=Symbol("style"),Na=Symbol("is custom element"),Ta=Symbol("is html"),ws=er?"link":"LINK",Yr=er?"input":"INPUT",xs=er?"option":"OPTION",Ma=er?"select":"SELECT";function Ze(t){if(K){var e=!1,r=()=>{if(!e){if(e=!0,Qt(t,"value")){var a=t.value;ce(t,"value",null),t.value=a}if(Qt(t,"checked")){var n=t.checked;ce(t,"checked",null),t.checked=n}}};t[Un]=r,la(r),Rn()}}function Vo(t,e){var r=tr(t);r.value===(r.value=e??void 0)||typeof e=="string"&&t.value===e||vr(t,e)}function Fo(t,e){var r=tr(t);r.checked!==(r.checked=e??void 0)&&ma(t,e)}function ce(t,e,r,a){var n=tr(t);if(!(K&&(n[e]=Xt(t,e),e==="src"||e==="srcset"||e==="href"&&Pe(t)===ws))){var o=n[e];o!==(n[e]=r)&&(r==null?qe(t,e):typeof r!="string"&&Ca(t).has(e)?t[e]=r:K&&(typeof r=="number"||typeof r=="boolean")&&o===String(r)||xr(t,e,r))}}function ks(t,e,r,a,n=!1,o=!1){K&&n&&Pe(t)===Yr&&("defaultValue"in r||"defaultChecked"in r||Ze(t));var s=tr(t),i=s[Na],d=!s[Ta];let f=K&&i;f&&De(!1);var c=e||{},w=Pe(t)===xs,p=Pe(t)===Ma;try{for(var k in e)!(k in r)&&k[0]+k[1]!=="$$"&&(r[k]=null);r.class?r.class=ds(r.class):(a||r[it])&&(r.class=null),r[lt]&&(r.style??(r.style=null));var E=Ca(t);if(Te==null&&Pe(t)===Yr&&"type"in r&&("value"in r||"__value"in r)){var m=r.type;(m!==c.type||m===void 0&&t.hasAttribute("type"))&&(c.type=m,ce(t,"type",m,o))}for(const T in r){let M=r[T];if(w&&T==="value"&&M==null){t.value=t.__value="",c[T]=M;continue}if(T==="class"){var v=Te==null&&t.namespaceURI===ba;Rt(t,v,M,a,e==null?void 0:e[it],r[it]),c[T]=M,c[it]=r[it];continue}if(T==="style"){ut(t,M,e==null?void 0:e[lt],r[lt]),c[T]=M,c[lt]=r[lt];continue}var b=c[T];if(!(M===b&&!(M===void 0&&Qt(t,T)))){c[T]=M;var N=T[0]+T[1];if(N!=="$$"&&!(N!=="on"&&T.length>2&&N.toLowerCase()==="on"))if(N==="on"){const R={},I="$$"+T;let D=T.slice(2);var A=Te==null&&Vn(D);if(Fn(D)&&(D=D.slice(0,-7),R.capture=!0),!A&&b){if(M!=null)continue;Kn(t,D,c[I],R),c[I]=null}if(A)Y(D,t,M),Dt([D]);else if(M!=null){let oe=function(...W){c[T].apply(this,W)};c[I]=jn(D,t,oe,R)}}else if(T==="style")ce(t,T,M);else if(T==="autofocus")Te==null&&Bn(t,!!M);else if(!i&&(T==="__value"||T==="value"&&M!=null))t.__value=M,(b==null||Te!=null||typeof M!="string"||t.value!==M)&&vr(t,M);else if(T==="selected"&&w)Aa(t,M);else{var x=T;d||(x=Wn(x));var B=x==="defaultValue"||x==="defaultChecked";if(p&&x==="defaultValue")continue;if(M==null&&!i&&!B)if(s[T]=null,(x==="value"||x==="checked")&&Te==null){let R=t;const I=e===void 0;if(x==="value"){let D=R.defaultValue;qe(R,x),Gn(R,D),vr(R,R.__value=I?D:null)}else{let D=R.defaultChecked;qe(R,x),Yn(R,D),ma(R,I?D:!1)}}else qe(t,T),x==="value"&&(t.__value=null);else B&&Te!=null||(B||(i||typeof M!="string")&&E.has(x)?(t[x]=M,x in s&&(s[x]=Jn)):(Te!=null||typeof M!="function")&&ce(t,x,M,o))}}}}finally{f&&De(!0)}return c}function Jr(t,e,r=[],a=[],n=[],o,s=!1,i=!1){zn(n,r,a,d=>{var f=void 0,c={},w=Pe(t)===Ma,p=!1;if(va(()=>{var E=e(...d.map(l)),m=ks(t,f,E,o,s,i);if(p&&w){var v=t;"defaultValue"in E&&Gr(v,E.defaultValue),"value"in E&&br(v,E.value)}for(let N of Object.getOwnPropertySymbols(c))E[N]||gt(c[N]);for(let N of Object.getOwnPropertySymbols(E)){var b=E[N];N.description===Hn&&(!f||b!==f[N])&&(c[N]&&gt(c[N]),c[N]=pt(()=>ys(t,()=>b))),m[N]=b}f=m}),w){var k=t;ha(()=>{var E=f;"defaultValue"in E&&Gr(k,E.defaultValue),br(k,E.value,!0),_s(k)})}p=!0})}function tr(t){var e;return t[e=In]??(t[e]={[Na]:Pe(t).includes("-"),[Ta]:t.namespaceURI===ba})}var Qr=new Map;function Ca(t){var e=Xt(t,"is"),r=e||Pe(t),a=Qr.get(r);if(a)return a;a=new Set,(!customElements||!(e||r.includes("-"))||customElements.get(e||r.toLowerCase()))&&Qr.set(r,a);for(var n,o=t,s=Element.prototype;s!==o;){n=qn(o);for(var i in n)n[i].set&&i!=="innerHTML"&&i!=="textContent"&&i!=="innerText"&&a.add(i);o=Dn(o)}return a}function ft(t,e,r=e){var a=new WeakSet;ya(t,"input",async n=>{var o=n?t.defaultValue:t.value;if(o=ur(t)?fr(o):o,r(o),ct!==null&&a.add(ct),await _a(),o!==(o=e())){var s=t.selectionStart,i=t.selectionEnd,d=t.value.length;if(t.value=o??"",i!==null){var f=t.value.length;s===i&&i===d&&f>d?(t.selectionStart=f,t.selectionEnd=f):(t.selectionStart=s,t.selectionEnd=Math.min(i,f))}}}),(K&&t.defaultValue!==t.value||bt(e)==null&&t.value)&&(r(ur(t)?fr(t.value):t.value),ct!==null&&a.add(ct)),$a(()=>{var n=e();t===document.activeElement&&a.has(Qn)||ur(t)&&n===fr(t.value)||t.type==="date"&&!n&&!t.value||n!==t.value&&(t.value=n??"")})}function Ko(t,e,r=e){ya(t,"change",a=>{var n=a?t.defaultChecked:t.checked;r(n)}),(K&&t.defaultChecked!==t.checked||bt(e)==null)&&r(t.checked),$a(()=>{var a=e();t.checked=!!a})}function ur(t){var e=t.type;return e==="number"||e==="range"}function fr(t){return t===""?null:+t}function Pa(t=!1){const e=Zn,r=e.l.u;if(!r)return;let a=()=>Ge(e.s);if(t){let n=0,o={};const s=ts(()=>{let i=!1;const d=e.s;for(const f in d)d[f]!==o[f]&&(o[f]=d[f],i=!0);return i&&n++,n});a=()=>l(s)}r.b.length&&Xn(()=>{Zr(e,a),Hr(r.b)}),tt(()=>{const n=bt(()=>r.m.map(es));return()=>{for(const o of n)typeof o=="function"&&o()}}),r.a.length&&tt(()=>{Zr(e,a),Hr(r.a)})}function Zr(t,e){if(t.l.s)for(const r of t.l.s)l(r);e()}const Es=()=>{const t=is;return{page:{subscribe:t.page.subscribe},navigating:{subscribe:t.navigating.subscribe},updated:t.updated}},As={subscribe(t){return Es().page.subscribe(t)}},Xr="flaron_theme_pref",ea=["#38bdf8","#4ade80","#a78bfa","#fb923c","#2dd4bf","#f472b6","#facc15","#60a5fa","#c084fc","#34d399"];function jo(t){let e=2166136261;for(let r=0;r<t.length;r++)e^=t.charCodeAt(r),e=Math.imul(e,16777619);return ea[Math.abs(e)%ea.length]}function Ss(){return typeof window>"u"||!window.matchMedia?"dark":window.matchMedia("(prefers-color-scheme: light)").matches?"light":"dark"}var mt,yt;class Ns{constructor(){ee(this,mt,L("system"));ee(this,yt,L("dark"));he(this,"initialized",!1)}get preference(){return l(P(this,mt))}set preference(e){h(P(this,mt),e,!0)}get resolved(){return l(P(this,yt))}set resolved(e){h(P(this,yt),e,!0)}init(){if(!(this.initialized||typeof window>"u")){this.initialized=!0;try{const e=localStorage.getItem(Xr);(e==="dark"||e==="light"||e==="system")&&(this.preference=e)}catch{}this.apply(),window.matchMedia&&window.matchMedia("(prefers-color-scheme: light)").addEventListener("change",()=>{this.preference==="system"&&this.apply()})}}set(e){this.preference=e;try{localStorage.setItem(Xr,e)}catch{}this.apply()}cycle(){const e=["dark","light","system"],r=e[(e.indexOf(this.preference)+1)%e.length];this.set(r)}apply(){this.resolved=this.preference==="system"?Ss():this.preference,typeof document<"u"&&document.documentElement.setAttribute("data-theme",this.resolved)}}mt=new WeakMap,yt=new WeakMap;const Bt=new Ns;class et extends Error{constructor(r,a,n){super(a);he(this,"status");he(this,"body");this.name="ApiError",this.status=r,this.body=n}}async function Be(t,e={}){const r=e.method??"GET",a={"X-Flaron-Admin":"1",Accept:"application/json",...e.headers??{}};let n=e.rawBody;n===void 0&&e.body!==void 0&&(a["Content-Type"]=a["Content-Type"]??"application/json",n=JSON.stringify(e.body));const o=await fetch(t,{method:r,headers:a,body:n,credentials:"same-origin",signal:e.signal});if(o.status===401&&e.redirectOn401!==!1&&ls)throw window.location.pathname!=="/login"&&Je("/login"),new et(401,"Authentication required");if(o.status===204)return;const d=(o.headers.get("content-type")||"").includes("application/json")?await o.json().catch(()=>null):await o.text().catch(()=>"");if(!o.ok){const f=d&&typeof d=="object"&&"error"in d&&typeof d.error=="string"?d.error:typeof d=="string"&&d.trim()?d.trim():`Request failed (${o.status})`;throw new et(o.status,f,d)}return d}const Ee={get:(t,e)=>Be(t,{...e,method:"GET"}),post:(t,e,r)=>Be(t,{...r,method:"POST",body:e}),put:(t,e,r)=>Be(t,{...r,method:"PUT",body:e}),patch:(t,e,r)=>Be(t,{...r,method:"PATCH",body:e}),del:(t,e)=>Be(t,{...e,method:"DELETE"}),upload:(t,e,r="POST",a)=>Be(t,{method:r,rawBody:e,headers:a})};function Bo(t){return encodeURIComponent(t)}function Oa(){return typeof window<"u"&&typeof window.PublicKeyCredential<"u"&&typeof navigator<"u"&&typeof navigator.credentials<"u"}function ht(t){const e=t.replace(/-/g,"+").replace(/_/g,"/"),r=(4-e.length%4)%4,a=atob(e+"=".repeat(r)),n=new Uint8Array(a.length);for(let o=0;o<a.length;o++)n[o]=a.charCodeAt(o);return n.buffer}function Ce(t){const e=t instanceof ArrayBuffer?new Uint8Array(t):new Uint8Array(t.buffer,t.byteOffset,t.byteLength);let r="";for(let a=0;a<e.length;a++)r+=String.fromCharCode(e[a]);return btoa(r).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/g,"")}function La(t,e){if(t instanceof DOMException){if(t.name==="NotAllowedError"||t.name==="AbortError")return e==="register"?"Passkey registration was cancelled or timed out.":"Passkey sign-in was cancelled or timed out.";if(t.name==="InvalidStateError")return"This passkey is already registered on this account.";if(t.name==="SecurityError")return"Passkeys require a valid HTTPS hostname matching Admin Host.";if(t.name==="NotSupportedError")return"This browser or device does not support the requested passkey algorithm."}return t instanceof Error&&t.message?t.message:e==="register"?"Passkey registration failed.":"Passkey authentication failed."}async function Wo(t){var f;if(!Oa())throw new Error("Passkeys are not supported in this browser or require HTTPS.");const e=t.publicKey&&typeof t.publicKey=="object"?t.publicKey:t,r=e.user,a=Array.isArray(e.excludeCredentials)?e.excludeCredentials.map(c=>{const w=c;return{...w,id:ht(String(w.id))}}):void 0,n={...e,challenge:ht(String(e.challenge)),user:{...r,id:ht(String(r.id))},excludeCredentials:a};let o;try{o=await navigator.credentials.create({publicKey:n})}catch(c){throw new Error(La(c,"register"))}if(!o||o.type!=="public-key")throw new Error("No passkey credential was returned by the browser.");const s=o,i=s.response,d=typeof i.getTransports=="function"?i.getTransports():void 0;return{id:s.id,rawId:Ce(s.rawId),type:s.type,authenticatorAttachment:s.authenticatorAttachment??void 0,response:{clientDataJSON:Ce(i.clientDataJSON),attestationObject:Ce(i.attestationObject),...d&&d.length>0?{transports:d}:{}},clientExtensionResults:((f=s.getClientExtensionResults)==null?void 0:f.call(s))??{}}}async function ta(t){var i;if(!Oa())throw new Error("Passkeys are not supported in this browser or require HTTPS.");const e=t.publicKey&&typeof t.publicKey=="object"?t.publicKey:t,r=Array.isArray(e.allowCredentials)?e.allowCredentials.map(d=>{const f=d;return{...f,id:ht(String(f.id))}}):void 0,a={...e,challenge:ht(String(e.challenge)),allowCredentials:r};let n;try{n=await navigator.credentials.get({publicKey:a})}catch(d){throw new Error(La(d,"sign in"))}if(!n||n.type!=="public-key")throw new Error("No passkey assertion was returned by the browser.");const o=n,s=o.response;return{id:o.id,rawId:Ce(o.rawId),type:o.type,authenticatorAttachment:o.authenticatorAttachment??void 0,response:{clientDataJSON:Ce(s.clientDataJSON),authenticatorData:Ce(s.authenticatorData),signature:Ce(s.signature),userHandle:s.userHandle?Ce(s.userHandle):void 0},clientExtensionResults:((i=o.getClientExtensionResults)==null?void 0:i.call(o))??{}}}function Ts(t){return!!(t&&typeof t=="object"&&!("is_admin"in t)&&("mfa_required"in t&&t.mfa_required||"mfa_enrollment_required"in t&&t.mfa_enrollment_required))}var _t,$t,wt,xt,kt;class Ms{constructor(){ee(this,_t,L(null));ee(this,$t,L(!0));ee(this,wt,L(!1));ee(this,xt,L(!1));ee(this,kt,L(null))}get user(){return l(P(this,_t))}set user(e){h(P(this,_t),e,!0)}get loading(){return l(P(this,$t))}set loading(e){h(P(this,$t),e,!0)}get checked(){return l(P(this,wt))}set checked(e){h(P(this,wt),e,!0)}get unauthenticated(){return l(P(this,xt))}set unauthenticated(e){h(P(this,xt),e,!0)}get loadError(){return l(P(this,kt))}set loadError(e){h(P(this,kt),e,!0)}get isAuthenticated(){return this.user!==null}get isAdmin(){var e,r;return!!((e=this.user)!=null&&e.is_admin||((r=this.user)==null?void 0:r.role)==="admin")}get canManage(){var e;return!!((e=this.user)!=null&&e.can_manage||this.isAdmin)}get hasMFA(){var e,r,a;return!!((e=this.user)!=null&&e.mfa_enabled||(r=this.user)!=null&&r.totp_enabled||(((a=this.user)==null?void 0:a.passkey_count)??0)>0)}get mfaEnrollRequired(){var e;return!!((e=this.user)!=null&&e.mfa_enroll_required)}setUser(e){this.user=e,this.checked=!0,this.unauthenticated=!1,this.loadError=null}async load(e=!1){if(this.checked&&!e&&!this.loadError)return this.user;this.loading=!0,this.loadError=null;const r=2;try{for(let a=1;a<=r;a++)try{const n=await Ee.get("/api/v1/me",{redirectOn401:!1});return this.setUser(n),n}catch(n){if(n instanceof et&&n.status===401)return this.user=null,this.checked=!0,this.unauthenticated=!0,this.loadError=null,null;if(a<r&&(!this.user||n instanceof et&&n.status===429)){await new Promise(o=>setTimeout(o,800*a));continue}return this.user?(this.checked=!0,this.unauthenticated=!1,this.user):(this.loadError=n instanceof et?n.status===429?"Admin API rate limit reached while verifying your session. Please retry in a moment.":`Failed to verify session (${n.status}): ${n.message}`:"Unable to reach Flaron Admin API. Check your connection and retry.",this.checked=!0,this.unauthenticated=!1,null)}return this.user}finally{this.loading=!1}}async login(e,r){const a=await Ee.post("/login",{username:e,password:r},{redirectOn401:!1});return Ts(a)||this.setUser(a),a}async loginMFATOTP(e){const r=await Ee.post("/login/mfa/totp",{code:e.trim()},{redirectOn401:!1});return this.setUser(r),r}async loginMFAPasskey(){const e=await Ee.post("/login/mfa/passkey/begin",{},{redirectOn401:!1}),r=await ta(e),a=await Ee.post("/login/mfa/passkey/finish",r,{redirectOn401:!1});return this.setUser(a),a}async loginPasskey(){const e=await Ee.post("/login/passkey/begin",{},{redirectOn401:!1}),r=await ta(e),a=await Ee.post("/login/passkey/finish",r,{redirectOn401:!1});return this.setUser(a),a}async logout(){try{await Ee.post("/logout",void 0,{redirectOn401:!1})}catch{}this.user=null,this.checked=!0,this.unauthenticated=!0,this.loadError=null,await Je("/login")}}_t=new WeakMap,$t=new WeakMap,wt=new WeakMap,xt=new WeakMap,kt=new WeakMap;const xe=new Ms;var Et,At,St,Nt;class Cs{constructor(){ee(this,Et,L(null));ee(this,At,L(!1));ee(this,St,L(0));ee(this,Nt,L(kr(Date.now())));he(this,"es",null);he(this,"retryTimer",null);he(this,"tickTimer",null);he(this,"retryDelayMs",1500);he(this,"refCount",0)}get data(){return l(P(this,Et))}set data(e){h(P(this,Et),e,!0)}get connected(){return l(P(this,At))}set connected(e){h(P(this,At),e,!0)}get lastUpdateMs(){return l(P(this,St))}set lastUpdateMs(e){h(P(this,St),e,!0)}get nowMs(){return l(P(this,Nt))}set nowMs(e){h(P(this,Nt),e,!0)}get secondsAgo(){return this.lastUpdateMs?Math.max(0,Math.floor((this.nowMs-this.lastUpdateMs)/1e3)):0}get isStale(){return this.lastUpdateMs>0&&this.secondsAgo>20}get freshnessLabel(){if(!this.lastUpdateMs)return this.connected?"Connecting…":"Offline";const e=this.secondsAgo;return e<8?"Live":e<60?`Updated ${e}s ago`:`Stale (${Math.floor(e/60)}m ago)`}connect(){this.refCount++,!this.es&&(this.tickTimer||(this.tickTimer=setInterval(()=>{this.nowMs=Date.now()},1e3)),this.openStream())}disconnect(){this.refCount=Math.max(0,this.refCount-1),!(this.refCount>0)&&this.teardown()}openStream(){this.retryTimer&&(clearTimeout(this.retryTimer),this.retryTimer=null),this.es&&(this.es.close(),this.es=null);const e=new EventSource("/sse/cluster");this.es=e,e.onopen=()=>{this.connected=!0,this.retryDelayMs=1500};const r=a=>{try{const n=JSON.parse(a);Array.isArray(n.nodes)&&(n.nodes=[...n.nodes].sort((o,s)=>o.id.localeCompare(s.id))),this.data=n,this.lastUpdateMs=Date.now(),this.nowMs=this.lastUpdateMs,this.connected=!0}catch{}};e.addEventListener("cluster",a=>{r(a.data)}),e.onmessage=a=>{r(a.data)},e.onerror=()=>{if(this.connected=!1,e.close(),this.es===e&&(this.es=null),this.refCount>0){const a=this.retryDelayMs;this.retryDelayMs=Math.min(3e4,Math.round(this.retryDelayMs*1.8)),this.retryTimer=setTimeout(()=>this.openStream(),a)}}}teardown(){this.retryTimer&&(clearTimeout(this.retryTimer),this.retryTimer=null),this.tickTimer&&(clearInterval(this.tickTimer),this.tickTimer=null),this.es&&(this.es.close(),this.es=null),this.connected=!1}}Et=new WeakMap,At=new WeakMap,St=new WeakMap,Nt=new WeakMap;const We=new Cs;rs();/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 * 
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 * 
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 * 
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 * 
 */const Ps={xmlns:"http://www.w3.org/2000/svg",width:24,height:24,viewBox:"0 0 24 24",fill:"none",stroke:"currentColor","stroke-width":2,"stroke-linecap":"round","stroke-linejoin":"round"};var Os=as("<svg><!><!></svg>");function F(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]),a=U(r,["name","color","size","strokeWidth","absoluteStrokeWidth","iconNode"]);qt(e,!1);let n=Me(e,"name",8,void 0),o=Me(e,"color",8,"currentColor"),s=Me(e,"size",8,24),i=Me(e,"strokeWidth",8,2),d=Me(e,"absoluteStrokeWidth",8,!1),f=Me(e,"iconNode",24,()=>[]);const c=(...E)=>E.filter((m,v,b)=>!!m&&b.indexOf(m)===v).join(" ");Pa();var w=Os();Jr(w,(E,m)=>({...Ps,...a,width:s(),height:s(),stroke:o(),"stroke-width":E,class:m}),[()=>(Ge(d()),Ge(i()),Ge(s()),bt(()=>d()?Number(i())*24/Number(s()):i())),()=>(Ge(n()),Ge(r),bt(()=>c("lucide-icon","lucide",n()?`lucide-${n()}`:"",r.class)))]);var p=_(w);Qe(p,1,f,vs,(E,m)=>{var v=ke(()=>ns(l(m),2));let b=()=>l(v)[0],N=()=>l(v)[1];var A=q(),x=O(A);ms(x,b,!0,(B,T)=>{Jr(B,()=>({...N()}))}),g(E,A)});var k=$(p);H(k,e,"default",{}),y(w),g(t,w),Ut()}function Ls(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["path",{d:"M5 12h14"}],["path",{d:"m12 5 7 7-7 7"}]];F(t,V({name:"arrow-right"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function zs(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["path",{d:"M3 3v16a2 2 0 0 0 2 2h16"}],["path",{d:"M18 17V9"}],["path",{d:"M13 17V5"}],["path",{d:"M8 17v-3"}]];F(t,V({name:"chart-column"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function Is(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["path",{d:"m6 9 6 6 6-6"}]];F(t,V({name:"chevron-down"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function Ds(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["circle",{cx:"12",cy:"12",r:"10"}],["line",{x1:"12",x2:"12",y1:"8",y2:"12"}],["line",{x1:"12",x2:"12.01",y1:"16",y2:"16"}]];F(t,V({name:"circle-alert"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function qs(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["circle",{cx:"12",cy:"12",r:"10"}],["path",{d:"m9 12 2 2 4-4"}]];F(t,V({name:"circle-check"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function Us(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["path",{d:"M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9Z"}]];F(t,V({name:"cloud"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function Rs(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["rect",{width:"16",height:"16",x:"4",y:"4",rx:"2"}],["rect",{width:"6",height:"6",x:"9",y:"9",rx:"1"}],["path",{d:"M15 2v2"}],["path",{d:"M15 20v2"}],["path",{d:"M2 15h2"}],["path",{d:"M2 9h2"}],["path",{d:"M20 15h2"}],["path",{d:"M20 9h2"}],["path",{d:"M9 2v2"}],["path",{d:"M9 20v2"}]];F(t,V({name:"cpu"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function Hs(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["ellipse",{cx:"12",cy:"5",rx:"9",ry:"3"}],["path",{d:"M3 5V19A9 3 0 0 0 21 19V5"}],["path",{d:"M3 12A9 3 0 0 0 21 12"}]];F(t,V({name:"database"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function Vs(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["circle",{cx:"12",cy:"12",r:"10"}],["path",{d:"M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"}],["path",{d:"M2 12h20"}]];F(t,V({name:"globe"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function Fs(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["circle",{cx:"12",cy:"12",r:"10"}],["path",{d:"M12 16v-4"}],["path",{d:"M12 8h.01"}]];F(t,V({name:"info"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function Ks(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["path",{d:"M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"}],["circle",{cx:"16.5",cy:"7.5",r:".5",fill:"currentColor"}]];F(t,V({name:"key-round"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function js(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["rect",{width:"7",height:"9",x:"3",y:"3",rx:"1"}],["rect",{width:"7",height:"5",x:"14",y:"3",rx:"1"}],["rect",{width:"7",height:"9",x:"14",y:"12",rx:"1"}],["rect",{width:"7",height:"5",x:"3",y:"16",rx:"1"}]];F(t,V({name:"layout-dashboard"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function Bs(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["rect",{width:"18",height:"11",x:"3",y:"11",rx:"2",ry:"2"}],["path",{d:"M7 11V7a5 5 0 0 1 10 0v4"}]];F(t,V({name:"lock"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function Ws(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["path",{d:"M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"}],["polyline",{points:"16 17 21 12 16 7"}],["line",{x1:"21",x2:"9",y1:"12",y2:"12"}]];F(t,V({name:"log-out"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function Gs(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["line",{x1:"4",x2:"20",y1:"12",y2:"12"}],["line",{x1:"4",x2:"20",y1:"6",y2:"6"}],["line",{x1:"4",x2:"20",y1:"18",y2:"18"}]];F(t,V({name:"menu"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function Ys(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["rect",{width:"20",height:"14",x:"2",y:"3",rx:"2"}],["line",{x1:"8",x2:"16",y1:"21",y2:"21"}],["line",{x1:"12",x2:"12",y1:"17",y2:"21"}]];F(t,V({name:"monitor"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function Js(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["path",{d:"M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"}]];F(t,V({name:"moon"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function Qs(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["rect",{x:"16",y:"16",width:"6",height:"6",rx:"1"}],["rect",{x:"2",y:"16",width:"6",height:"6",rx:"1"}],["rect",{x:"9",y:"2",width:"6",height:"6",rx:"1"}],["path",{d:"M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3"}],["path",{d:"M12 12V8"}]];F(t,V({name:"network"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function Zs(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["rect",{width:"18",height:"18",x:"3",y:"3",rx:"2"}],["path",{d:"M9 3v18"}],["path",{d:"m16 15-3-3 3-3"}]];F(t,V({name:"panel-left-close"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function Xs(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["rect",{width:"18",height:"18",x:"3",y:"3",rx:"2"}],["path",{d:"M9 3v18"}],["path",{d:"m14 9 3 3-3 3"}]];F(t,V({name:"panel-left-open"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function ra(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["circle",{cx:"11",cy:"11",r:"8"}],["path",{d:"m21 21-4.3-4.3"}]];F(t,V({name:"search"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function eo(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["rect",{width:"20",height:"8",x:"2",y:"2",rx:"2",ry:"2"}],["rect",{width:"20",height:"8",x:"2",y:"14",rx:"2",ry:"2"}],["line",{x1:"6",x2:"6.01",y1:"6",y2:"6"}],["line",{x1:"6",x2:"6.01",y1:"18",y2:"18"}]];F(t,V({name:"server"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function to(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["path",{d:"M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"}],["circle",{cx:"12",cy:"12",r:"3"}]];F(t,V({name:"settings"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function ro(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["path",{d:"M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"}],["path",{d:"M12 8v4"}],["path",{d:"M12 16h.01"}]];F(t,V({name:"shield-alert"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function ao(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["path",{d:"M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"}],["path",{d:"m9 12 2 2 4-4"}]];F(t,V({name:"shield-check"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function no(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["circle",{cx:"12",cy:"12",r:"4"}],["path",{d:"M12 2v2"}],["path",{d:"M12 20v2"}],["path",{d:"m4.93 4.93 1.41 1.41"}],["path",{d:"m17.66 17.66 1.41 1.41"}],["path",{d:"M2 12h2"}],["path",{d:"M20 12h2"}],["path",{d:"m6.34 17.66-1.41 1.41"}],["path",{d:"m19.07 4.93-1.41 1.41"}]];F(t,V({name:"sun"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function so(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["path",{d:"m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"}],["path",{d:"M12 9v4"}],["path",{d:"M12 17h.01"}]];F(t,V({name:"triangle-alert"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function oo(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["path",{d:"M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"}],["circle",{cx:"12",cy:"7",r:"4"}]];F(t,V({name:"user"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function Zt(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["path",{d:"M18 6 6 18"}],["path",{d:"m6 6 12 12"}]];F(t,V({name:"x"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}function io(t,e){const r=U(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const a=[["path",{d:"M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14z"}]];F(t,V({name:"zap"},()=>r,{get iconNode(){return a},children:(n,o)=>{var s=q(),i=O(s);H(i,e,"default",{}),g(n,s)},$$slots:{default:!0}}))}var Tt;class lo{constructor(){ee(this,Tt,L(kr([])));he(this,"nextId",0);he(this,"timers",new Map)}get items(){return l(P(this,Tt))}set items(e){h(P(this,Tt),e,!0)}add(e,r,a){const n=++this.nextId,o=(a==null?void 0:a.timeoutMs)??(e==="error"?7e3:4e3),s={id:n,variant:e,message:r,actionLabel:a==null?void 0:a.actionLabel,onAction:a==null?void 0:a.onAction,timeoutMs:o};if(this.items=[...this.items.slice(-4),s],o>0){const i=setTimeout(()=>this.dismiss(n),o);this.timers.set(n,i)}return n}success(e){return this.add("success",e)}error(e){return this.add("error",e)}warning(e){return this.add("warning",e)}info(e){return this.add("info",e)}runAction(e){const r=this.items.find(a=>a.id===e);if(r!=null&&r.onAction)try{r.onAction()}catch(a){console.error("Toast action failed:",a)}this.dismiss(e)}dismiss(e){const r=this.timers.get(e);r&&(clearTimeout(r),this.timers.delete(e)),this.items=this.items.filter(a=>a.id!==e)}}Tt=new WeakMap;const Gt=new lo;var co=j('<p class="mt-0.5 text-xs" style="color: var(--text-muted);"> </p>'),uo=j('<div class="flex items-center justify-end gap-2 border-t px-5 py-3.5" style="border-color: var(--border); background: var(--bg-raised);"><!></div>'),fo=j('<div class="fixed inset-0 z-[500] flex items-center justify-center p-4" style="background: var(--bg-overlay);"><button type="button" class="fixed inset-0 cursor-default" aria-label="Close dialog" tabindex="-1"></button> <div role="dialog" aria-modal="true" tabindex="-1" style="background: var(--bg-surface); border-color: var(--border-strong);"><div class="flex items-start justify-between gap-4 border-b px-5 py-4" style="border-color: var(--border);"><div><h2 class="text-base font-semibold" style="color: var(--text-primary);"> </h2> <!></div> <button type="button" class="btn-ghost rounded-md p-1.5" aria-label="Close dialog"><!></button></div> <div class="flex-1 overflow-y-auto px-5 py-4"><!></div> <!></div></div>');function za(t,e){qt(e,!0);let r=Me(e,"subtitle",3,""),a=Me(e,"size",3,"md"),n=L(null),o=null;const s=`modal-title-${Math.random().toString(36).slice(2,9)}`,i={sm:"max-w-md",md:"max-w-lg",lg:"max-w-2xl",xl:"max-w-4xl"};tt(()=>{if(!e.open)return;o=document.activeElement instanceof HTMLElement?document.activeElement:null;const p=requestAnimationFrame(()=>{if(!l(n))return;(l(n).querySelector('button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])')??l(n)).focus()});return()=>{cancelAnimationFrame(p),o==null||o.focus()}});function d(p){if(e.open){if(p.key==="Escape"){p.preventDefault(),e.onClose();return}if(p.key==="Tab"&&l(n)){const k=Array.from(l(n).querySelectorAll('button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'));if(k.length===0)return;const E=k[0],m=k[k.length-1];p.shiftKey&&document.activeElement===E?(p.preventDefault(),m.focus()):!p.shiftKey&&document.activeElement===m&&(p.preventDefault(),E.focus())}}}var f=q();Wt("keydown",wa,d);var c=O(f);{var w=p=>{var k=fo(),E=_(k),m=$(E,2),v=_(m),b=_(v),N=_(b),A=Q(N,!0),x=$(N,2);{var B=W=>{var J=co(),te=Q(J,!0);se(()=>Z(te,r())),g(W,J)};ne(x,W=>{r()&&W(B)})}y(b);var T=$(b,2),M=_(T);Zt(M,{class:"h-4 w-4"}),y(T),y(v);var R=$(v,2),I=_(R);pr(I,()=>e.children),y(R);var D=$(R,2);{var oe=W=>{var J=uo(),te=_(J);pr(te,()=>e.footer),y(J),g(W,J)};ne(D,W=>{e.footer&&W(oe)})}y(m),hr(m,W=>h(n,W),()=>l(n)),y(k),se(()=>{ce(m,"aria-labelledby",s),Rt(m,1,`relative z-10 flex max-h-[90vh] w-full flex-col overflow-hidden rounded-xl border shadow-2xl ${i[a()]??""}`),ce(N,"id",s),Z(A,e.title)}),Y("click",E,function(...W){var J;(J=e.onClose)==null||J.apply(this,W)}),Y("click",T,function(...W){var J;(J=e.onClose)==null||J.apply(this,W)}),g(p,k)};ne(c,p=>{e.open&&p(w)})}g(t,f),Ut()}Dt(["click"]);var vo=j('<button type="button" class="fixed inset-0 z-40 lg:hidden" style="background: var(--bg-overlay);" aria-label="Close navigation"></button>'),ho=j('<span class="font-mono text-sm font-bold tracking-widest uppercase" style="color: var(--text-primary);">FLARON</span>'),po=j('<div class="mb-1 px-2.5 text-[11px] font-semibold uppercase tracking-wider" style="color: var(--text-muted);"> </div>'),go=j('<span class="truncate"> </span>'),bo=j('<li><a class="flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm font-medium transition-colors hover:bg-[var(--bg-hover)]"><!> <!></a></li>'),mo=j('<div class="mb-4"><!> <ul class="space-y-0.5"></ul></div>'),yo=j('<span class="font-mono font-medium" style="color: var(--text-primary);"> </span> <span style="color: var(--text-muted);">·</span>',1),_o=j('<button type="button" class="inline-flex items-center justify-center gap-1 rounded-md px-2 py-1 text-xs font-medium transition-colors"><!> <span> </span></button>'),$o=j('<div role="menu" class="absolute right-0 top-full z-50 mt-2 w-64 overflow-hidden rounded-xl border" style="background: var(--bg-surface); border-color: var(--border-strong); box-shadow: var(--shadow-lg);"><div class="border-b px-3.5 py-3" style="border-color: var(--border);"><div class="truncate text-sm font-semibold" style="color: var(--text-primary);"> </div> <div class="mt-0.5 text-xs" style="color: var(--text-muted);"> </div></div> <div class="border-b px-3.5 py-2.5" style="border-color: var(--border);"><div class="mb-1.5 text-[11px] font-semibold uppercase tracking-wider" style="color: var(--text-muted);">Appearance</div> <div class="grid grid-cols-3 gap-1 rounded-lg p-1" style="background: var(--bg-raised);"></div></div> <div class="p-1.5"><a href="/account" role="menuitem" class="flex w-full items-center gap-2 rounded-[3px] px-2.5 py-2 text-left text-xs font-medium transition-colors hover:bg-[var(--bg-hover)]" style="color: var(--text-primary);"><!> <span>Account Security</span></a> <button type="button" role="menuitem" class="flex w-full items-center gap-2 rounded-[3px] px-2.5 py-2 text-left text-xs font-medium transition-colors hover:bg-[var(--danger-bg)]" style="color: var(--danger-text);"><!> <span>Sign Out</span></button></div></div>'),wo=j('<div class="relative"><button type="button" class="inline-flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors hover:bg-[var(--bg-hover)]" style="background: var(--bg-raised); border-color: var(--border); color: var(--text-primary);" aria-haspopup="menu"><!> <span class="max-w-[120px] truncate"> </span> <span class="hidden rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase sm:inline" style="background: var(--accent-muted); color: var(--accent-text);"> </span> <!></button> <!></div>'),xo=j('<div class="px-4 py-8 text-center text-xs" style="color: var(--text-muted);">No matching pages, sites, or actions.</div>'),ko=j('<button type="button" class="flex w-full items-center justify-between gap-3 rounded-lg px-3 py-2 text-left text-xs transition-colors"><div class="min-w-0 flex-1"><div class="truncate font-medium"> </div> <div class="truncate text-[11px]" style="color: var(--text-muted);"> </div></div> <span class="flex shrink-0 items-center gap-1.5"><span class="rounded px-1.5 py-0.5 text-[10px]" style="background: var(--bg-raised); color: var(--text-muted);"> </span> <!></span></button>'),Eo=j('<div class="fixed inset-0 z-[520] flex items-start justify-center p-4 pt-[12vh]" style="background: var(--bg-overlay);" role="dialog" aria-modal="true" aria-label="Quick navigation" tabindex="-1"><div class="w-full max-w-lg overflow-hidden rounded-xl border" style="background: var(--bg-surface); border-color: var(--border-strong); box-shadow: var(--shadow-lg);"><div class="relative border-b px-3.5 py-2.5" style="border-color: var(--border);"><!> <input type="text" class="w-full bg-transparent py-1 pl-7 pr-8 text-sm focus:outline-none" style="color: var(--text-primary);" placeholder="Jump to a page, website, or action…"/> <button type="button" class="absolute right-3 top-1/2 -translate-y-1/2 rounded p-1 text-xs" style="color: var(--text-muted);" aria-label="Close quick jump"><!></button></div> <div class="max-h-80 overflow-y-auto p-1.5"><!></div></div></div>'),Ao=j('<button type="button" class="btn btn-secondary">Cancel</button> <button type="submit" form="self-password-form" class="btn btn-primary"> </button>',1),So=j('<div class="rounded-lg border px-3 py-2 text-xs" style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);" role="alert"> </div>'),No=j('<form id="self-password-form" class="space-y-3.5"><!> <div><label class="label" for="pw-current">Current password</label> <input id="pw-current" type="password" class="input" autocomplete="current-password" required=""/></div> <div><label class="label" for="pw-new">New password</label> <input id="pw-new" type="password" class="input" autocomplete="new-password" minlength="12" required=""/> <p class="field-hint">At least 12 characters.</p></div> <div><label class="label" for="pw-confirm">Confirm new password</label> <input id="pw-confirm" type="password" class="input" autocomplete="new-password" minlength="12" required=""/></div></form>'),To=j('<a class="skip-link" href="#main-content">Skip to content</a> <div class="flex min-h-screen" style="background: var(--bg-canvas);"><!> <aside style="background: var(--bg-surface); border-color: var(--border);" aria-label="Primary navigation"><div class="flex h-14 shrink-0 items-center justify-between border-b px-3.5" style="border-color: var(--border);"><a href="/" class="flex items-center gap-2.5 overflow-hidden"><img src="/logo.svg" alt="Flaron" class="h-7 w-7 shrink-0"/> <!></a> <button type="button" class="btn-ghost rounded p-1.5 lg:hidden" aria-label="Close navigation"><!></button></div> <nav class="flex-1 overflow-y-auto px-2 py-3"></nav> <div class="hidden shrink-0 border-t p-2 lg:flex lg:justify-end" style="border-color: var(--border);"><button type="button" class="btn-ghost rounded-md p-2"><!></button></div></aside> <div class="flex min-w-0 flex-1 flex-col"><header class="sticky top-0 z-30 flex h-14 shrink-0 items-center justify-between gap-3 border-b px-4 lg:px-6" style="background: var(--bg-surface); border-color: var(--border);"><div class="flex items-center gap-2.5"><button type="button" class="btn-ghost rounded-md p-1.5 lg:hidden" aria-label="Open navigation menu"><!></button> <a href="/nodes" class="hidden items-center gap-2 rounded-full border px-2.5 py-1 text-xs transition-colors hover:border-[var(--accent-text)] sm:inline-flex" style="background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);" title="Live cluster stream — click to view Edge Nodes"><span class="h-2 w-2 rounded-full"></span> <!> <span style="color: var(--text-muted);"> </span></a></div> <div class="flex items-center gap-2"><button type="button" class="inline-flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs transition-colors hover:bg-[var(--bg-hover)]" style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);" aria-label="Quick jump (Command K)"><!> <span class="hidden sm:inline">Jump to…</span> <kbd class="hidden rounded border px-1 py-0.5 font-mono text-[10px] sm:inline" style="border-color: var(--border-strong); background: var(--bg-surface);">⌘K</kbd></button> <!></div></header> <main id="main-content" class="flex-1 p-4 lg:p-6"><div class="mx-auto w-full max-w-[1440px]"><!></div></main></div></div> <!> <!>',1);function Go(t,e){qt(e,!0);const r=()=>ss(As,"$page",a),[a,n]=os();let o=L(!1),s=L(!1),i=L(!1),d=L(null),f=L(!1),c=L(""),w=L(""),p=L(""),k=L(""),E=L(!1),m=L(!1),v=L(""),b=L(0),N=L(null),A=L(kr([])),x=L(!1);const B=[{label:"Monitor",items:[{label:"Overview",href:"/",icon:js,exact:!0},{label:"Traffic & Analytics",href:"/analytics",icon:zs},{label:"Security Center",href:"/security",icon:ro,matchPrefixes:["/waf","/tor"]}]},{label:"Websites & Network",items:[{label:"Sites & Domains",href:"/domains",icon:Vs},{label:"Backend Origins",href:"/origins",icon:eo},{label:"DNS & Routing",href:"/dns",icon:Qs,matchPrefixes:["/nameservers","/georouting","/sovereignty"]},{label:"TLS Certificates",href:"/certs",icon:Bs},{label:"Identity & Access",href:"/halo",icon:Ks,adminOnly:!0}]},{label:"Build at the Edge",items:[{label:"Static Hosting (Nebula)",href:"/nebula",icon:Us},{label:"Edge Rules & Functions",href:"/auroras",icon:io,matchPrefixes:["/flares"]},{label:"Storage & Media Cache",href:"/quasar",icon:Hs,matchPrefixes:["/comet"]}]},{label:"Cluster & Admin",items:[{label:"Edge Nodes",href:"/nodes",icon:Rs},{label:"Settings & Access",href:"/settings",icon:to,adminOnly:!0,matchPrefixes:["/users","/audit"]}]}];function T(u,S){return S.exact?u===S.href:S.href==="/"?u==="/":u===S.href||u.startsWith(S.href+"/")?!0:S.matchPrefixes?S.matchPrefixes.some(G=>u===G||u.startsWith(G+"/")):!1}let M=ke(()=>B.map(u=>({...u,items:u.items.filter(S=>!S.adminOnly||xe.isAdmin)})).filter(u=>u.items.length>0)),R=ke(()=>{if(!xe.user)return"";if(xe.isAdmin)return"Admin · Full Cluster";const u=xe.user.allowed_domains??[];if(u.includes("*"))return"Operator · All domains";const S=u.length;return`Operator · ${S} ${S===1?"domain":"domains"}`}),I=ke(()=>{const u=[];for(const C of l(M))for(const re of C.items)u.push({id:`nav-${re.href}`,label:re.label,description:re.href,group:"Pages",action:()=>{h(m,!1),Je(re.href)}});const S=[{label:"Shield Profiles",href:"/security/profiles"},{label:"Global Firewall (WAF)",href:"/waf",adminOnly:!0},{label:"Tor & Onion Services",href:"/tor"},{label:"Identity & Access (Halo)",href:"/halo",adminOnly:!0},{label:"DNS Failover Pools",href:"/dns/pools"},{label:"Nameserver Groups",href:"/nameservers"},{label:"Geo-Routing Policies",href:"/georouting",adminOnly:!0},{label:"Edge Sovereignty",href:"/sovereignty"},{label:"Edge Functions (Flares)",href:"/flares"},{label:"Object Storage (Quasar)",href:"/quasar"},{label:"Media Cache (Comet)",href:"/comet"},{label:"Static Hosting Deploy Keys",href:"/nebula/keys"},{label:"Account Security",href:"/account"},{label:"Users & API Keys",href:"/users",adminOnly:!0},{label:"Audit Log",href:"/audit",adminOnly:!0}];for(const C of S)C.adminOnly&&!xe.isAdmin||u.push({id:`sub-${C.href}`,label:C.label,description:C.href,group:"Pages",action:()=>{h(m,!1),Je(C.href)}});for(const C of l(A))u.push({id:`dom-${C.domain}`,label:C.domain,description:C.redirect_to?`Redirect → ${C.redirect_to}`:C.origin?`Origin: ${C.origin}`:"Site configuration",group:"Sites & Domains",action:()=>{h(m,!1),Je(`/domains/${encodeURIComponent(C.domain)}`)}});u.push({id:"act-account-security",label:"Account Security (Passkeys, MFA & Password)",description:"Manage passkeys, authenticator app, recovery codes, and password",group:"Actions",action:()=>{h(m,!1),Je("/account")}},{id:"act-theme",label:`Cycle Color Theme (currently ${Bt.preference})`,description:"Switch between Dark, Light, and System themes",group:"Actions",action:()=>{Bt.cycle(),h(m,!1)}});const G=l(v).trim().toLowerCase();return G?u.filter(C=>`${C.label} ${C.description} ${C.group}`.toLowerCase().includes(G)).slice(0,20):u.slice(0,18)});async function D(){var u;if(h(v,""),h(b,0),h(m,!0),await _a(),(u=l(N))==null||u.focus(),!l(x)){h(x,!0);try{h(A,await Ee.get("/api/v1/domains"),!0)}catch{}}}function oe(u){(u.metaKey||u.ctrlKey)&&u.key.toLowerCase()==="k"?(u.preventDefault(),l(m)?h(m,!1):D()):u.key==="Escape"&&(l(m)&&h(m,!1),l(i)&&h(i,!1))}function W(u){var S;u.key==="ArrowDown"?(u.preventDefault(),l(I).length>0&&h(b,(l(b)+1)%l(I).length)):u.key==="ArrowUp"?(u.preventDefault(),l(I).length>0&&h(b,(l(b)-1+l(I).length)%l(I).length)):u.key==="Enter"?(u.preventDefault(),(S=l(I)[l(b)])==null||S.action()):u.key==="Escape"&&(u.preventDefault(),u.stopPropagation(),h(m,!1))}tt(()=>{l(v),h(b,0)}),tt(()=>{if(!l(i))return;const u=S=>{l(d)&&S.target instanceof Node&&!l(d).contains(S.target)&&h(i,!1)};return document.addEventListener("mousedown",u,!0),()=>document.removeEventListener("mousedown",u,!0)});async function J(){if(h(k,""),!l(c)||!l(w)){h(k,"Both current and new password are required.");return}if(l(w).length<12){h(k,"New password must be at least 12 characters.");return}if(l(w)!==l(p)){h(k,"New passwords do not match.");return}h(E,!0);try{await Ee.put("/api/v1/me/password",{current_password:l(c),new_password:l(w)}),Gt.success("Password updated successfully."),h(f,!1),h(c,""),h(w,""),h(p,"")}catch(u){h(k,u instanceof et?u.message:"Failed to update password.",!0)}finally{h(E,!1)}}const te=[{value:"light",label:"Light",icon:no},{value:"dark",label:"Dark",icon:Js},{value:"system",label:"System",icon:Ys}];var Ae=To();Wt("keydown",wa,oe);var _e=$(O(Ae),2),Oe=_(_e);{var Ht=u=>{var S=vo();Y("click",S,()=>h(s,!1)),g(u,S)};ne(Oe,u=>{l(s)&&u(Ht)})}var Le=$(Oe,2),Ue=_(Le),Re=_(Ue),Vt=$(_(Re),2);{var ge=u=>{var S=ho();g(u,S)};ne(Vt,u=>{l(o)||u(ge)})}y(Re);var He=$(Re,2),Ia=_(He);Zt(Ia,{class:"h-4 w-4"}),y(He),y(Ue);var rr=$(Ue,2);Qe(rr,21,()=>l(M),u=>u.label,(u,S)=>{var G=mo(),C=_(G);{var re=ae=>{var ie=po(),ue=Q(ie,!0);se(()=>Z(ue,l(S).label)),g(ae,ie)};ne(C,ae=>{l(o)||ae(re)})}var de=$(C,2);Qe(de,21,()=>l(S).items,ae=>ae.href,(ae,ie)=>{const ue=ke(()=>T(r().url.pathname,l(ie))),Se=ke(()=>l(ie).icon);var $e=bo(),X=_($e),z=_(X);Vr(z,()=>l(Se),(be,ve)=>{ve(be,{class:"h-4 w-4 shrink-0"})});var fe=$(z,2);{var Ne=be=>{var ve=go(),ze=Q(ve,!0);se(()=>Z(ze,l(ie).label)),g(be,ve)};ne(fe,be=>{l(o)||be(Ne)})}y(X),y($e),se(()=>{ce(X,"href",l(ie).href),ce(X,"aria-current",l(ue)?"page":void 0),ce(X,"title",l(o)?l(ie).label:void 0),ut(X,l(ue)?"background: var(--accent-muted); color: var(--accent-text);":"color: var(--text-secondary);")}),Y("click",X,()=>h(s,!1)),g(ae,$e)}),y(de),y(G),g(u,G)}),y(rr);var Er=$(rr,2),Ft=_(Er),Da=_(Ft);{var qa=u=>{Xs(u,{class:"h-4 w-4"})},Ua=u=>{Zs(u,{class:"h-4 w-4"})};ne(Da,u=>{l(o)?u(qa):u(Ua,-1)})}y(Ft),y(Er),y(Le);var Ar=$(Le,2),ar=_(Ar),nr=_(ar),rt=_(nr),Ra=_(rt);Gs(Ra,{class:"h-5 w-5"}),y(rt);var Sr=$(rt,2),Nr=_(Sr),Tr=$(Nr,2);{var Ha=u=>{var S=yo(),G=O(S),C=Q(G,!0);Ye(2),se(()=>Z(C,We.data.node_id)),g(u,S)};ne(Tr,u=>{var S;(S=We.data)!=null&&S.node_id&&u(Ha)})}var Va=$(Tr,2),Fa=Q(Va,!0);y(Sr),y(nr);var Mr=$(nr,2),Kt=_(Mr),Ka=_(Kt);ra(Ka,{class:"h-3.5 w-3.5"}),Ye(4),y(Kt);var ja=$(Kt,2);{var Ba=u=>{var S=wo(),G=_(S),C=_(G);oo(C,{class:"h-3.5 w-3.5",style:"color: var(--text-muted);"});var re=$(C,2),de=Q(re,!0),ae=$(re,2),ie=Q(ae,!0),ue=$(ae,2);{let X=ke(()=>l(i)?"rotate-180":"");Is(ue,{get class(){return`h-3.5 w-3.5 transition-transform ${l(X)??""}`},style:"color: var(--text-muted);"})}y(G);var Se=$(G,2);{var $e=X=>{var z=$o(),fe=_(z),Ne=_(fe),be=Q(Ne,!0),ve=$(Ne,2),ze=Q(ve,!0);y(fe);var we=$(fe,2),Ve=$(_(we),2);Qe(Ve,21,()=>te,Ke=>Ke.value,(Ke,je)=>{const or=ke(()=>l(je).icon),ir=ke(()=>Bt.preference===l(je).value);var me=_o(),st=_(me);Vr(st,()=>l(or),(Za,Xa)=>{Xa(Za,{class:"h-3 w-3"})});var Ja=$(st,2),Qa=Q(Ja,!0);y(me),se(()=>{ut(me,l(ir)?"background: var(--bg-surface); color: var(--text-primary); box-shadow: var(--shadow-sm);":"color: var(--text-muted);"),Z(Qa,l(je).label)}),Y("click",me,()=>Bt.set(l(je).value)),g(Ke,me)}),y(Ve),y(we);var at=$(we,2),Fe=_(at),sr=_(Fe);ao(sr,{class:"h-3.5 w-3.5",style:"color: var(--text-muted);"}),Ye(2),y(Fe);var nt=$(Fe,2),jt=_(nt);Ws(jt,{class:"h-3.5 w-3.5"}),Ye(2),y(nt),y(at),y(z),se(()=>{Z(be,xe.user.username),Z(ze,l(R))}),Y("click",Fe,()=>h(i,!1)),Y("click",nt,()=>{h(i,!1),xe.logout()}),g(X,z)};ne(Se,X=>{l(i)&&X($e)})}y(S),hr(S,X=>h(d,X),()=>l(d)),se(()=>{ce(G,"aria-expanded",l(i)),Z(de,xe.user.username),Z(ie,xe.isAdmin?"admin":"operator")}),Y("click",G,()=>h(i,!l(i))),g(u,S)};ne(ja,u=>{xe.user&&u(Ba)})}y(Mr),y(ar);var Cr=$(ar,2),Pr=_(Cr),Wa=_(Pr);pr(Wa,()=>e.children),y(Pr),y(Cr),y(Ar),y(_e);var Or=$(_e,2);{var Ga=u=>{var S=Eo(),G=_(S),C=_(G),re=_(C);ra(re,{class:"pointer-events-none absolute left-4 top-1/2 h-4 w-4 -translate-y-1/2",style:"color: var(--text-muted);"});var de=$(re,2);Ze(de),hr(de,z=>h(N,z),()=>l(N));var ae=$(de,2),ie=_(ae);Zt(ie,{class:"h-4 w-4"}),y(ae),y(C);var ue=$(C,2),Se=_(ue);{var $e=z=>{var fe=xo();g(z,fe)},X=z=>{var fe=q(),Ne=O(fe);Qe(Ne,19,()=>l(I),(be,ve)=>`${be.id}-${ve}`,(be,ve,ze)=>{var we=ko(),Ve=_(we),at=_(Ve),Fe=Q(at,!0),sr=$(at,2),nt=Q(sr,!0);y(Ve);var jt=$(Ve,2),Ke=_(jt),je=Q(Ke,!0),or=$(Ke,2);{var ir=me=>{Ls(me,{class:"h-3.5 w-3.5",style:"color: var(--accent-text);"})};ne(or,me=>{l(ze)===l(b)&&me(ir)})}y(jt),y(we),se(()=>{ut(we,`background: ${l(ze)===l(b)?"var(--bg-hover)":"transparent"}; color: var(--text-primary);`),Z(Fe,l(ve).label),Z(nt,l(ve).description),Z(je,l(ve).group)}),Wt("mouseenter",we,()=>h(b,l(ze),!0)),Y("click",we,function(...me){var st;(st=l(ve).action)==null||st.apply(this,me)}),g(be,we)}),g(z,fe)};ne(Se,z=>{l(I).length===0?z($e):z(X,-1)})}y(ue),y(G),y(S),Y("click",S,z=>{z.target===z.currentTarget&&h(m,!1)}),Y("keydown",S,z=>{z.key==="Escape"&&(z.stopPropagation(),h(m,!1))}),Y("keydown",de,W),ft(de,()=>l(v),z=>h(v,z)),Y("click",ae,()=>h(m,!1)),g(u,S)};ne(Or,u=>{l(m)&&u(Ga)})}var Ya=$(Or,2);za(Ya,{get open(){return l(f)},title:"Change Password",subtitle:"Update your account password. Minimum 12 characters.",size:"sm",onClose:()=>h(f,!1),footer:S=>{var G=Ao(),C=O(G),re=$(C,2),de=Q(re,!0);se(()=>{re.disabled=l(E),Z(de,l(E)?"Updating…":"Update password")}),Y("click",C,()=>h(f,!1)),g(S,G)},children:(S,G)=>{var C=No(),re=_(C);{var de=z=>{var fe=So(),Ne=Q(fe,!0);se(()=>Z(Ne,l(k))),g(z,fe)};ne(re,z=>{l(k)&&z(de)})}var ae=$(re,2),ie=$(_(ae),2);Ze(ie),y(ae);var ue=$(ae,2),Se=$(_(ue),2);Ze(Se),Ye(2),y(ue);var $e=$(ue,2),X=$(_($e),2);Ze(X),y($e),y(C),Wt("submit",C,z=>{z.preventDefault(),J()}),ft(ie,()=>l(c),z=>h(c,z)),ft(Se,()=>l(w),z=>h(w,z)),ft(X,()=>l(p),z=>h(p,z)),g(S,C)},$$slots:{footer:!0,default:!0}}),se(()=>{var u;Rt(Le,1,`fixed inset-y-0 left-0 z-50 flex flex-col border-r transition-all duration-150 lg:static lg:translate-x-0 ${l(s)?"translate-x-0":"-translate-x-full"} ${l(o)?"w-16":"w-60"}`),ce(Ft,"aria-label",l(o)?"Expand sidebar":"Collapse sidebar"),ce(rt,"aria-expanded",l(s)),ut(Nr,`background: ${We.isStale||!We.connected?"var(--warning-text)":((u=We.data)==null?void 0:u.health_status)==="healthy"?"var(--success-text)":"var(--warning-text)"};`),Z(Fa,We.freshnessLabel)}),Y("click",He,()=>h(s,!1)),Y("click",Ft,()=>h(o,!l(o))),Y("click",rt,()=>h(s,!l(s))),Y("click",Kt,D),g(t,Ae),Ut(),n()}Dt(["click","keydown"]);var Mt,Ct,Pt,Ot,Lt,zt,It;class Mo{constructor(){ee(this,Mt,L(!1));ee(this,Ct,L("Confirm"));ee(this,Pt,L("Are you sure?"));ee(this,Ot,L("Confirm"));ee(this,Lt,L("Cancel"));ee(this,zt,L(!1));ee(this,It,L(""));he(this,"resolver",null)}get open(){return l(P(this,Mt))}set open(e){h(P(this,Mt),e,!0)}get title(){return l(P(this,Ct))}set title(e){h(P(this,Ct),e,!0)}get message(){return l(P(this,Pt))}set message(e){h(P(this,Pt),e,!0)}get confirmLabel(){return l(P(this,Ot))}set confirmLabel(e){h(P(this,Ot),e,!0)}get cancelLabel(){return l(P(this,Lt))}set cancelLabel(e){h(P(this,Lt),e,!0)}get danger(){return l(P(this,zt))}set danger(e){h(P(this,zt),e,!0)}get requireText(){return l(P(this,It))}set requireText(e){h(P(this,It),e,!0)}ask(e){return this.title=e.title,this.message=e.message,this.confirmLabel=e.confirmLabel??"Confirm",this.cancelLabel=e.cancelLabel??"Cancel",this.danger=e.danger??!1,this.requireText=e.requireText??"",this.open=!0,new Promise(r=>{this.resolver=r})}accept(){var e;this.open=!1,(e=this.resolver)==null||e.call(this,!0),this.resolver=null}cancel(){var e;this.open=!1,(e=this.resolver)==null||e.call(this,!1),this.resolver=null}}Mt=new WeakMap,Ct=new WeakMap,Pt=new WeakMap,Ot=new WeakMap,Lt=new WeakMap,zt=new WeakMap,It=new WeakMap;const le=new Mo;var Co=j('<button type="button" class="btn btn-secondary"> </button> <button type="button"> </button>',1),Po=j('<div class="mt-4"><label class="label" for="confirm-require-input">Type <code class="font-mono font-semibold"> </code> to confirm</label> <input id="confirm-require-input" type="text" class="input font-mono" autocomplete="off"/></div>'),Oo=j('<p class="text-sm leading-relaxed" style="color: var(--text-secondary);"> </p> <!>',1);function Yo(t,e){qt(e,!0);let r=L("");tt(()=>{le.open||h(r,"")});let a=ke(()=>!le.requireText||l(r).trim()===le.requireText.trim());za(t,{get open(){return le.open},get title(){return le.title},size:"sm",onClose:()=>le.cancel(),footer:o=>{var s=Co(),i=O(s),d=Q(i,!0),f=$(i,2),c=Q(f,!0);se(()=>{Z(d,le.cancelLabel),Rt(f,1,`btn ${le.danger?"btn-danger":"btn-primary"}`),f.disabled=!l(a),Z(c,le.confirmLabel)}),Y("click",i,()=>le.cancel()),Y("click",f,()=>le.accept()),g(o,s)},children:(o,s)=>{var i=Oo(),d=O(i),f=Q(d,!0),c=$(d,2);{var w=p=>{var k=Po(),E=_(k),m=$(_(E)),v=Q(m,!0);Ye(),y(E);var b=$(E,2);Ze(b),y(k),se(()=>{Z(v,le.requireText),ce(b,"placeholder",le.requireText)}),ft(b,()=>l(r),N=>h(r,N)),g(p,k)};ne(c,p=>{le.requireText&&p(w)})}se(()=>Z(f,le.message)),g(o,i)},$$slots:{footer:!0,default:!0}}),Ut()}Dt(["click"]);var Lo=j('<button type="button" class="btn btn-sm btn-secondary shrink-0"> </button>'),zo=j('<div style="background: var(--bg-surface); border-color: var(--border-strong); color: var(--text-primary);"><span class="mt-0.5 shrink-0"><!></span> <div class="min-w-0 flex-1 text-sm leading-snug"> </div> <!> <button type="button" class="btn-ghost rounded p-1" aria-label="Dismiss notification"><!></button></div>'),Io=j('<div class="pointer-events-none fixed bottom-4 left-1/2 z-[600] flex w-full max-w-md -translate-x-1/2 flex-col gap-2 px-4" role="region" aria-label="Notifications" aria-live="polite" aria-atomic="false"></div>');function Jo(t,e){qt(e,!1);const r={success:"border-l-4 border-l-green-500",error:"border-l-4 border-l-red-500",warning:"border-l-4 border-l-amber-500",info:"border-l-4 border-l-blue-500"};Pa();var a=Io();Qe(a,5,()=>Gt.items,n=>n.id,(n,o)=>{var s=zo(),i=_(s),d=_(i);{var f=A=>{qs(A,{class:"h-4 w-4",style:"color: var(--success-text);"})},c=A=>{Ds(A,{class:"h-4 w-4",style:"color: var(--danger-text);"})},w=A=>{so(A,{class:"h-4 w-4",style:"color: var(--warning-text);"})},p=A=>{Fs(A,{class:"h-4 w-4",style:"color: var(--accent-text);"})};ne(d,A=>{l(o).variant==="success"?A(f):l(o).variant==="error"?A(c,1):l(o).variant==="warning"?A(w,2):A(p,-1)})}y(i);var k=$(i,2),E=Q(k,!0),m=$(k,2);{var v=A=>{var x=Lo(),B=Q(x,!0);se(()=>Z(B,l(o).actionLabel)),Y("click",x,()=>Gt.runAction(l(o).id)),g(A,x)};ne(m,A=>{l(o).actionLabel&&A(v)})}var b=$(m,2),N=_(b);Zt(N,{class:"h-3.5 w-3.5"}),y(b),y(s),se(()=>{Rt(s,1,`pointer-events-auto flex items-start gap-2.5 rounded-lg border px-3.5 py-3 shadow-lg ${r[l(o).variant]??""}`),ce(s,"role",l(o).variant==="error"?"alert":"status"),Z(E,l(o).message)}),Y("click",b,()=>Gt.dismiss(l(o).id)),g(n,s)}),y(a),g(t,a),Ut()}Dt(["click"]);export{no as $,et as A,Ws as B,qs as C,to as D,Hs as E,Fs as F,Vs as G,Fo as H,F as I,pr as J,Ks as K,Bs as L,za as M,Qs as N,Bt as O,Ts as P,Is as Q,zs as R,ao as S,so as T,Yo as U,Jo as V,Go as W,Zt as X,ds as Y,io as Z,Ys as _,xe as a,Js as a0,ft as b,Rt as c,Ee as d,Qe as e,Bo as f,le as g,ut as h,eo as i,Us as j,Ls as k,vs as l,Ko as m,H as n,Rs as o,As as p,ro as q,Ze as r,ce as s,Gt as t,We as u,jo as v,Vo as w,ra as x,Oa as y,Wo as z};
