import"./C5uZMXde.js";import{I as l,j as s}from"./B_PDMjtL.js";import{z as m,f as _,a as d}from"./C8zP7Knz.js";import{l as c,b as u}from"./CvjDL7zc.js";function v(e,a){const t=c(a,["children","$$slots","$$events","$$legacy"]);/**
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
 */const i=[["path",{d:"M21 12a9 9 0 1 1-9-9c2.52 0 4.93 1 6.74 2.74L21 8"}],["path",{d:"M21 3v5h-5"}]];l(e,u({name:"rotate-cw"},()=>t,{get iconNode(){return i},children:(o,f)=>{var n=m(),r=_(n);s(r,a,"default",{}),d(o,n)},$$slots:{default:!0}}))}const p=[{name:"display_name",label:"Display Name"},{name:"given_name",label:"First / Given Name"},{name:"family_name",label:"Last / Family Name"},{name:"phone_number",label:"Phone Number"},{name:"address",label:"Mailing Address"},{name:"locale",label:"Language / Locale"},{name:"timezone",label:"Timezone"}];function $(){return{registration_mode:"invite_only",email_mode:"required_verified",allowed_login_methods:["password","passkey"],mfa_policy:"optional",check_breached_passwords:!0,require_form_gate:!0,pow_difficulty:0,reset_token_ttl_minutes:30,invite_token_ttl_hours:72,magic_token_ttl_minutes:15,verify_token_ttl_hours:24,field_policies:p.map(e=>({field_name:e.name,requirement:e.name==="display_name"?"optional":"hidden",user_editable:!0,include_in_jwt:e.name==="display_name"})),custom_fields:[]}}function w(e,a){if(Array.isArray(e))return e;if(e&&typeof e=="object"&&a in e){const t=e[a];if(Array.isArray(t))return t}return[]}export{p as B,v as R,$ as d,w as u};
