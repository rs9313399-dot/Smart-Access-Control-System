/*
  Universal Smart Access Control System - ESP8266 NodeMCU
  Standalone: Wi-Fi AP + local web dashboard + IR keypad + Servo/Solenoid lock.
  Core: ESP8266 Arduino core 3.x   Board: NodeMCU 1.0 (ESP-12E Module)

  NOT validated for high-security commercial use. See README.md.

  IR learning fixes in this version:
   - Learn mode times out after 20 s and can be cancelled from the web UI
   - Web UI now reports "saved" / "code already used" / "timed out"
   - Bigger IR capture buffer + 50 ms timeout (long frames no longer split/overflow)
   - RC5/RC6 toggle bit masked, 64-bit codes folded to 32 bit
   - Held key no longer repeats digits; protocol name shown in test mode
   - v3: 15 ms IR timeout (50 ms merged NEC repeat frames), learn needs 2 identical reads,
     200 ms debounce, '*' entry no longer hidden by old LCD message, dropped-frame counter
   NOTE: after flashing this version, re-learn all remote keys.
*/
#include <ESP8266WiFi.h>
#include <ESP8266WebServer.h>
#include <DNSServer.h>
#include <EEPROM.h>
#include <Wire.h>
#include <Servo.h>
#include <LiquidCrystal_I2C.h>
#include <IRremoteESP8266.h>
#include <IRrecv.h>
#include <IRutils.h>
#include <bearssl/bearssl_hash.h>
#include <pgmspace.h>

#include <Arduino.h>

// Persistent configuration (stored in EEPROM emulation, CRC protected)
struct Config {
  uint32_t magic;
  uint8_t  configured;      // 0 = first-time setup still required
  uint8_t  passLen;         // length of access password (digits)
  uint8_t  lockType;        // 0 = servo, 1 = solenoid
  uint8_t  servoLocked;     // degrees
  uint8_t  servoUnlocked;   // degrees
  uint8_t  autoRelock;      // 1 = relock after unlock duration (solenoid is always auto)
  uint8_t  otpLen;          // 4..8
  uint8_t  otpMax;          // max successful uses per OTP (1 = single-use)
  uint16_t unlockSec;       // door unlock duration (servo)
  uint16_t solSec;          // solenoid activation duration (max 60)
  uint32_t otpValidSec;     // OTP validity
  char     ssid[33];
  char     wpass[33];
  uint8_t  masterSalt[8];
  uint8_t  masterHash[32];
  uint8_t  accSalt[8];
  uint8_t  accHash[32];
  uint32_t irCodes[13];     // 0-9, Enter, Clear, Cancel (0 = not mapped)
  uint32_t crc;             // MUST stay last
};

// OTP lives in RAM only (never written to flash). Only a salted hash is kept.
struct Otp {
  bool     exists;
  bool     revoked;
  bool     expLogged;
  uint8_t  len;
  uint8_t  maxUses;
  uint8_t  uses;
  uint8_t  salt[8];
  uint8_t  hash[32];
  uint32_t createdMs;
  uint32_t validMs;
};

struct LogE {
  uint32_t t;   // uptime seconds
  uint8_t  e;   // event id
};

// Buzzer pattern: alternating ON/OFF durations in ms, starting with ON
struct Pat {
  const uint16_t* d;
  uint8_t n;
};

const char INDEX_HTML[] PROGMEM = R"HTML(<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" href="data:,">
<title>Smart Access</title>
<style>
:root{color-scheme:light;--bg:#f3f6f3;--fg:#17251f;--mut:#52645c;--card:#fff;--line:#d5dfd9;--accent:#087769;--accent-soft:#e2f3ef;--ok:#08795b;--bad:#b83d32;--warn:#f0ca62;--focus:#159282;--device-bg:#e2f4f0;--device-line:#b8ddd5;--device-ink:#087769;--wifi-bg:#e7effd;--wifi-line:#bfd0f2;--wifi-ink:#285ca8;--lock-bg:#e7f4e9;--lock-line:#c2dfc6;--lock-ink:#28703b;--mech-bg:#f0eafa;--mech-line:#d8c8ed;--mech-ink:#7045a1;--otp-bg:#fff3d9;--otp-line:#eed99f;--otp-ink:#805900;--last-bg:#ffede5;--last-line:#f0cbb9;--last-ink:#a64d28;--rem-bg:#e5f3f8;--rem-line:#bfdeea;--rem-ink:#17617a;--mem-bg:#faeaf0;--mem-line:#ecc6d3;--mem-ink:#963e5d}
@media(prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#101815;--fg:#edf4ef;--mut:#a5b4ac;--card:#19231f;--line:#35443d;--accent:#66cbbb;--accent-soft:#203a35;--ok:#62d29c;--bad:#ff8175;--warn:#e3bb52;--focus:#73d7c8;--device-bg:#19332f;--device-line:#2c554d;--device-ink:#82d8c7;--wifi-bg:#1d2c43;--wifi-line:#344c70;--wifi-ink:#a9c5ff;--lock-bg:#1c3425;--lock-line:#31583c;--lock-ink:#9bd7a4;--mech-bg:#30253c;--mech-line:#503c67;--mech-ink:#d0b1f5;--otp-bg:#352c19;--otp-line:#5a4924;--otp-ink:#f3d37e;--last-bg:#39271f;--last-line:#64402f;--last-ink:#ffc09e;--rem-bg:#1a3039;--rem-line:#2a4d5b;--rem-ink:#94d8ed;--mem-bg:#35232c;--mem-line:#583544;--mem-ink:#f0b3c9}}
*{box-sizing:border-box}
[hidden]{display:none!important}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header{display:flex;justify-content:space-between;align-items:center;padding:14px 20px;background:var(--card);border-bottom:2px solid var(--line)}
h1{margin:0;font-size:17px;letter-spacing:.075em;text-transform:uppercase}
.pill{display:inline-flex;align-items:center;gap:7px;padding:5px 10px;border:1px solid var(--ok);border-radius:999px;color:var(--ok);font:700 11px/1.2 system-ui,sans-serif;letter-spacing:.05em}
.pill:before{content:"";width:7px;height:7px;border-radius:50%;background:currentColor}
.pill.bad{color:var(--bad);border-color:var(--bad)}
nav{display:flex;gap:2px;overflow-x:auto;background:var(--card);border-bottom:1px solid var(--line);scrollbar-width:thin;scrollbar-color:var(--line) transparent}
nav button{flex:0 0 auto;min-height:46px;padding:10px 16px;border:0;border-bottom:2px solid transparent;background:none;color:var(--mut);font:600 12px/1.2 system-ui,sans-serif;cursor:pointer;text-transform:uppercase;letter-spacing:.045em}
nav button:hover{color:var(--fg);background:var(--bg)}
nav button.on{border-bottom-color:var(--accent);background:var(--accent-soft);color:var(--accent)}
main{max-width:1080px;margin:0 auto;padding:24px 20px}
.section-title{margin:0 0 14px;font-size:18px;letter-spacing:-.02em}
.card{margin-bottom:16px;padding:18px;background:var(--card);border:1px solid var(--line);border-radius:8px;box-shadow:0 2px 6px rgba(20,40,30,.045)}
.card h2{margin:0 0 12px;color:var(--accent);font-size:14px;text-transform:uppercase;letter-spacing:.065em}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px}
.tile{min-width:0;padding:13px;background:var(--tile-bg,var(--card));border:1px solid var(--tile-line,var(--line));border-radius:6px}
.tile small{display:block;margin-bottom:5px;color:var(--tile-ink,var(--mut));text-transform:uppercase;font-size:10px;font-weight:650;letter-spacing:.075em}
.tile.dev{--tile-bg:var(--device-bg);--tile-line:var(--device-line);--tile-ink:var(--device-ink)}
.tile.wifi{--tile-bg:var(--wifi-bg);--tile-line:var(--wifi-line);--tile-ink:var(--wifi-ink)}
.tile.lock{--tile-bg:var(--lock-bg);--tile-line:var(--lock-line);--tile-ink:var(--lock-ink)}
.tile.mech{--tile-bg:var(--mech-bg);--tile-line:var(--mech-line);--tile-ink:var(--mech-ink)}
.tile.otp{--tile-bg:var(--otp-bg);--tile-line:var(--otp-line);--tile-ink:var(--otp-ink)}
.tile.last{--tile-bg:var(--last-bg);--tile-line:var(--last-line);--tile-ink:var(--last-ink)}
.tile.rem{--tile-bg:var(--rem-bg);--tile-line:var(--rem-line);--tile-ink:var(--rem-ink)}
.tile.mem{--tile-bg:var(--mem-bg);--tile-line:var(--mem-line);--tile-ink:var(--mem-ink)}
.tile b{font-size:16px;line-height:1.35;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}
label{display:block;margin:12px 0 5px;color:var(--mut);font-size:11px;font-weight:650;text-transform:uppercase;letter-spacing:.055em}
input,select{width:100%;min-height:44px;padding:9px 11px;border:1px solid var(--line);border-radius:5px;background:var(--bg);color:var(--fg);font:inherit}
input:focus,select:focus{border-color:var(--accent)}
.row{display:flex;gap:8px;flex-wrap:wrap;margin-top:14px}
button.b{min-height:44px;padding:10px 15px;border:1px solid var(--accent);border-radius:5px;background:var(--accent);color:#fff;font:700 12px/1.2 system-ui,sans-serif;text-transform:uppercase;letter-spacing:.04em;cursor:pointer}
button.b:hover{filter:brightness(.94)}
button.b:active{transform:translateY(1px)}
button.b.o{background:transparent;color:var(--accent)}
button.b.d{border-color:var(--bad);background:var(--bad);color:#fff}
button:focus-visible,input:focus-visible,select:focus-visible{outline:3px solid var(--focus);outline-offset:2px}
.mut{color:var(--mut);font-size:13px}
.big{margin-top:12px;padding:14px;border:1px dashed var(--accent);border-radius:6px;color:var(--accent);font:700 32px/1.3 ui-monospace,SFMono-Regular,Consolas,monospace;letter-spacing:.18em;text-align:center;font-variant-numeric:tabular-nums}
.keys{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px}
.key{padding:10px;background:var(--card);border:1px solid var(--line);border-radius:5px}
.key.learn{border-color:var(--warn);background:var(--warn);color:#17251f}
.key code{display:block;min-height:18px;margin:5px 0;color:var(--mut);font-size:12px}
table{width:100%;border-collapse:collapse}
td{padding:9px;border-bottom:1px solid var(--line);font-size:13px}
td:first-child{width:1%;color:var(--mut);white-space:nowrap}
#toast{position:fixed;left:50%;bottom:20px;max-width:90%;padding:11px 16px;transform:translateX(-50%);border-radius:6px;background:var(--fg);color:var(--bg);font-weight:600;box-shadow:0 4px 16px rgba(0,0,0,.2);opacity:0;pointer-events:none;transition:opacity .2s}
#toast.show{opacity:1}
#toast.bad{background:var(--bad);color:#fff}
.wrap{width:min(420px,100%);margin:8vh auto;padding:16px}
body{display:flex;flex-direction:column;min-height:100vh}
footer{margin-top:auto;padding:18px 14px;text-align:center;color:var(--mut);font-size:13px}
footer a{color:inherit;font-weight:400;text-decoration:none}
@media(max-width:620px){
 header{padding:13px 15px}
 nav{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:0;overflow:visible}
 nav button{min-width:0;min-height:42px;padding:9px 3px;border-right:1px solid var(--line);font-size:10px;letter-spacing:.025em}
 main{padding:18px 14px}
 .grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:9px}
 .tile{padding:11px}
 .tile b{font-size:14px}
 .row button{flex:1 1 auto}
 .keys{grid-template-columns:repeat(2,minmax(0,1fr))}
}
@media(max-width:360px){nav button{font-size:9px}.grid{gap:7px}.tile{padding:9px}}
</style></head><body>

<div id="auth" class="wrap" hidden>
 <div class="card"><h2 id="aTitle">Admin login</h2>
  <div id="loginF"><label for="l1">Master password</label><input id="l1" type="password" autocomplete="current-password">
   <div class="row"><button class="b" onclick="doLogin()">Login</button></div></div>
  <div id="setupF" hidden>
   <p class="mut">First-time setup. Set a master password (admin) and a NEW access password (digits only, used on the IR remote). The default 123456 is not accepted.</p>
   <label for="s1">Master password (8-32 chars)</label><input id="s1" type="password" autocomplete="new-password">
   <label for="s2">Confirm master password</label><input id="s2" type="password" autocomplete="new-password">
   <label for="s3">New access password (4-8 digits)</label><input id="s3" type="password" inputmode="numeric" autocomplete="off">
   <label for="s4">Confirm access password</label><input id="s4" type="password" inputmode="numeric" autocomplete="off">
   <div class="row"><button class="b" onclick="doSetup()">Save &amp; continue</button></div></div>
 </div></div>

<div id="app" hidden>
<header><h1>Smart Access</h1><span id="pill" class="pill" role="status" aria-live="polite">...</span></header>
<nav id="nav" aria-label="Device settings"></nav>
<main>

<section id="t_overview">
 <h2 class="section-title">Device overview</h2>
 <div class="grid" id="ovg"></div>
</section>

<section id="t_access" hidden><div class="card"><h2>Change access password</h2>
 <p class="mut">Used on the IR remote. Digits only. The length of the new password becomes the required length. Master password is required every time.</p>
 <label for="a1">New access password (4-8 digits)</label><input id="a1" type="password" inputmode="numeric" autocomplete="off">
 <label for="a2">Confirm new access password</label><input id="a2" type="password" inputmode="numeric" autocomplete="off">
 <label for="a3">Master password</label><input id="a3" type="password" autocomplete="current-password">
 <div class="row"><button class="b" onclick="chgAcc()">Update access password</button></div></div></section>

<section id="t_otp" hidden>
 <div class="card"><h2>One-time password</h2>
  <div class="grid">
   <div class="tile"><small>Status</small><b id="x_st">-</b></div>
   <div class="tile"><small>Created</small><b id="x_cr">-</b></div>
   <div class="tile"><small>Expires</small><b id="x_ex">-</b></div>
   <div class="tile"><small>Remaining</small><b id="x_rm">-</b></div>
   <div class="tile"><small>Uses</small><b id="x_us">-</b></div></div>
  <div id="otpBox" class="big" hidden></div>
  <p class="mut" id="otpNote" hidden>Shown once. The device keeps only a salted hash, in RAM. Enter it on the IR remote then press Enter.</p>
  <div class="row"><button class="b" onclick="genOtp()">Generate OTP</button><button class="b d" onclick="revOtp()">Revoke OTP</button></div></div>
 <div class="card"><h2>OTP settings (apply to next OTP)</h2>
  <label for="o_len">OTP length (4-8 digits)</label><input id="o_len" type="number" min="4" max="8">
  <label for="o_val">Validity</label><div class="row" style="margin:0"><input id="o_val" type="number" min="1" style="flex:2"><select id="o_unit" style="flex:1" aria-label="Validity unit"><option value="60">minutes</option><option value="1">seconds</option></select></div>
  <label for="o_max">Max successful uses (1 = single-use)</label><input id="o_max" type="number" min="1" max="10">
  <div class="row"><button class="b" onclick="saveOtp()">Save OTP settings</button></div></div>
</section>

<section id="t_ir" hidden>
 <div class="card"><h2>Remote buttons</h2>
  <p class="mut">Click Learn, then press the remote button you want, and press the SAME button a second time to confirm (20 s). Codes are saved on the device. Different remotes use different codes.</p>
  <div class="keys" id="keys"></div>
  <div class="row"><button class="b o" onclick="learn(-1)">Cancel learning</button></div></div>
 <div class="card"><h2>Live receiver / test</h2>
  <div class="grid"><div class="tile"><small>Last code</small><b id="ir_last">-</b></div><div class="tile"><small>Mapped to</small><b id="ir_fn">-</b></div><div class="tile"><small>Dropped frames</small><b id="ir_bad">0</b></div></div>
  <div class="row"><button class="b o" id="testBtn" onclick="toggleTest()">Start test mode</button></div>
  <p class="mut">Test mode (60 s) shows pressed codes without entering anything into the password buffer.</p></div>
</section>

<section id="t_lock" hidden><div class="card"><h2>Lock configuration</h2>
 <label for="k_type">Mechanism</label><select id="k_type"><option value="0">Servo motor</option><option value="1">Solenoid lock</option></select>
 <label for="k_sl">Servo locked angle (0-180)</label><input id="k_sl" type="number" min="0" max="180">
 <label for="k_su">Servo unlocked angle (0-180)</label><input id="k_su" type="number" min="0" max="180">
 <label for="k_ar">Automatic relock</label><select id="k_ar"><option value="1">Enabled</option><option value="0">Disabled (servo only, relock manually)</option></select>
 <p class="mut">Solenoid always relocks automatically so the coil can't overheat.</p>
 <div class="row"><button class="b" onclick="saveLock()">Save</button><button class="b o" onclick="lockAct('test')">Test unlock</button><button class="b o" onclick="lockAct('close')">Lock now</button></div></div></section>

<section id="t_time" hidden><div class="card"><h2>Timing</h2>
 <label for="m_u">Door unlock duration - servo (seconds)</label><input id="m_u" type="number" min="1" max="3600">
 <label for="m_s">Solenoid activation duration (seconds, max 60)</label><input id="m_s" type="number" min="1" max="60">
 <div class="row"><button class="b" onclick="saveTime()">Save timing</button></div>
 <p class="mut" id="m_sum"></p>
 <p class="mut">OTP validity and usage limit are set in the OTP tab. Door unlock duration and OTP validity are independent.</p></div></section>

<section id="t_dev" hidden>
 <div class="card"><h2>Wi-Fi access point</h2>
  <label for="w_s">SSID</label><input id="w_s" maxlength="32">
  <label for="w_p">Wi-Fi password (empty = open, otherwise 8-32)</label><input id="w_p" type="password" maxlength="32" autocomplete="new-password">
  <label for="w_m">Master password</label><input id="w_m" type="password" autocomplete="current-password">
  <div class="row"><button class="b" onclick="saveWifi()">Save (applies after restart)</button></div></div>
 <div class="card"><h2>Master password</h2>
  <label for="p_o">Current master password</label><input id="p_o" type="password" autocomplete="current-password">
  <label for="p_n">New master password (8-32)</label><input id="p_n" type="password" autocomplete="new-password">
  <div class="row"><button class="b" onclick="chgMaster()">Change master password</button></div></div>
 <div class="card"><h2>Device</h2><div class="row" style="margin-top:0">
  <button class="b o" onclick="restart()">Restart device</button><button class="b o" onclick="logout()">Logout</button></div>
  <label for="r_m">Reset configuration (needs master password)</label><input id="r_m" type="password" autocomplete="current-password">
  <div class="row"><button class="b d" onclick="factory()">Factory reset</button></div></div>
</section>

<section id="t_logs" hidden><div class="card"><h2>Activity log (newest first)</h2>
 <p class="mut">Kept in RAM (last 32 events), cleared on restart. Passwords and OTPs are never logged.</p>
 <table id="logT"></table><div class="row"><button class="b o" onclick="loadLogs()">Refresh</button></div></div></section>

</main></div>
<footer>Powered by <a href="https://yvytechnologies.com/" target="_blank" rel="noopener noreferrer">YVY Technologies</a></footer>
<div id="toast" role="status" aria-live="polite"></div>

<script>
const $=i=>document.getElementById(i);
const TABS=[['overview','Overview'],['access','Access'],['otp','OTP'],['ir','IR Remote'],['lock','Lock'],['time','Timing'],['dev','Device'],['logs','Logs']];
const KN=['0','1','2','3','4','5','6','7','8','9','Enter / OK','Clear / Backspace','Cancel'];
const OV=[['dev','Device'],['wifi','Wi-Fi'],['lock','Lock status'],['mech','Mechanism'],['otp','OTP'],['last','Last access attempt'],['rem','Unlock remaining'],['mem','Free memory']];
let T='',poll=0,prevL=-1,lsP=-1,ldP=-1,lpP=0,lmP=-1,cur='overview',testOn=false,setupMode=false,C={};
const dur=s=>{s=Math.max(0,s|0);const h=s/3600|0,m=s%3600/60|0,x=s%60;return(h?h+'h ':'')+(h||m?m+'m ':'')+x+'s'};
function toast(m,b){const t=$('toast');t.textContent=m;t.className=b?'show bad':'show';clearTimeout(t._h);t._h=setTimeout(()=>t.className='',2800)}
async function api(p,d){
 const o={headers:{'X-Token':T}};if(d){o.method='POST';o.body=new URLSearchParams(d)}
 let r;try{r=await fetch(p,o)}catch(e){$('pill').textContent='OFFLINE';$('pill').className='pill bad';throw e}
 if(r.status==401){showAuth();throw 'auth'}
 const j=await r.json();if(j.ok===false&&j.err)toast(j.err,1);return j}
async function showAuth(){
 clearInterval(poll);$('app').hidden=true;$('auth').hidden=false;
 const s=await (await fetch('/api/state')).json();setupMode=!s.configured;
 $('aTitle').textContent=setupMode?'First-time setup':'Admin login';$('setupF').hidden=!setupMode;$('loginF').hidden=setupMode}
function enter(j){T=j.token;$('auth').hidden=true;$('app').hidden=false;
 ['l1','s1','s2','s3','s4'].forEach(i=>$(i).value='');lsP=-1;ldP=-1;lmP=-1;lpP=0;prevL=-1;tab('overview');loadCfg();tick();clearInterval(poll);poll=setInterval(tick,1000)}
async function doLogin(){const j=await api('/api/login',{mpw:$('l1').value});if(j.ok)enter(j)}
async function doSetup(){
 if($('s1').value!==$('s2').value)return toast('Master passwords do not match',1);
 if($('s3').value!==$('s4').value)return toast('Access passwords do not match',1);
 const j=await api('/api/setup',{mpw:$('s1').value,apw:$('s3').value});if(j.ok)enter(j)}
async function logout(){try{await api('/api/logout',{})}catch(e){}T='';showAuth()}

function buildUI(){
 $('nav').innerHTML=TABS.map(t=>`<button id="n_${t[0]}" onclick="tab('${t[0]}')">${t[1]}</button>`).join('');
 $('ovg').innerHTML=OV.map(o=>`<div class="tile ${o[0]}"><small>${o[1]}</small><b id="o_${o[0]}">-</b></div>`).join('');
 $('keys').innerHTML=KN.map((n,i)=>`<div class="key" id="key${i}"><b>${n}</b><code id="c${i}"></code><button class="b o" onclick="learn(${i})">Learn</button></div>`).join('')}
function tab(n){cur=n;TABS.forEach(t=>{$('t_'+t[0]).hidden=t[0]!=n;$('n_'+t[0]).className=t[0]==n?'on':''});
 if(n=='logs')loadLogs();if(n!='overview'&&n!='logs')loadCfg()}
async function loadCfg(){const c=await api('/api/cfg');if(!c.ok)return;C=c;
 $('k_type').value=c.lockType;$('k_sl').value=c.servoLocked;$('k_su').value=c.servoUnlocked;$('k_ar').value=c.autoRelock;
 $('m_u').value=c.unlockSec;$('m_s').value=c.solSec;$('o_len').value=c.otpLen;$('o_max').value=c.otpMax;
 if(c.otpValidSec%60==0){$('o_val').value=c.otpValidSec/60;$('o_unit').value=60}else{$('o_val').value=c.otpValidSec;$('o_unit').value=1}
 $('w_s').value=c.ssid;c.codes.forEach((x,i)=>$('c'+i).textContent=x||'not set');
 $('m_sum').textContent='Current: OTP valid '+dur(c.otpValidSec)+', '+c.otpMax+' use(s). Door unlock '+dur(c.lockType?c.solSec:c.unlockSec)+'.'}
async function tick(){
 let s;try{s=await api('/api/status')}catch(e){return}
 $('pill').textContent='ONLINE';$('pill').className='pill';
 const set=(i,v)=>{$('o_'+i).textContent=v};
 set('dev','Online - up '+dur(s.up));set('wifi',s.ssid+' - '+s.clients+' client(s) - '+s.ip);
 set('lock',s.lock);set('mech',s.type?'Solenoid':'Servo');
 set('otp',s.otp+(s.otp=='Active'?' - '+dur(s.otpRem)+' left - '+s.otpUses+'/'+s.otpMax+' used':''));
 set('last',s.last?s.last+' - '+dur(s.lastAge)+' ago':'None yet');
 set('rem',s.lock=='UNLOCKED'?(s.rem<0?'Manual lock':dur(s.rem)):'-');set('mem',(s.heap/1024).toFixed(1)+' KB');
 $('x_st').textContent=s.otp;
 if(s.otp=='Active'||s.otp=='Used'||s.otp=='Expired'||s.otp=='Revoked'){
  $('x_cr').textContent=new Date(Date.now()-s.otpAge*1000).toLocaleTimeString();
  $('x_ex').textContent=new Date(Date.now()-s.otpAge*1000+s.otpValid*1000).toLocaleTimeString();
  $('x_rm').textContent=s.otp=='Active'?dur(s.otpRem):'-';$('x_us').textContent=s.otpUses+' / '+s.otpMax}
 else{['x_cr','x_ex','x_rm','x_us'].forEach(i=>$(i).textContent='-')}
 if(s.otp!='Active'){$('otpBox').hidden=true;$('otpNote').hidden=true}
 $('ir_last').textContent=s.irLast?s.irLast+' '+s.irProto+' ('+dur(s.irLastAge)+' ago)':'-';$('ir_fn').textContent=s.irFn;$('ir_bad').textContent=s.bad;
 testOn=!!s.test;$('testBtn').textContent=testOn?'Stop test mode':'Start test mode';
 for(let i=0;i<13;i++)$('key'+i).className='key'+(s.learn==i?' learn':'');
 if(lsP>=0&&s.ls!=lsP){loadCfg();toast('Button saved')}
 else if(prevL>=0&&s.learn<0)toast('Learning stopped / timed out',1);
 else if(s.lp&&!lpP)toast('Press the same button once more to confirm');
 if(ldP>=0&&s.ld!=ldP)toast('That code is already used by another key',1);
 if(lmP>=0&&s.lm!=lmP)toast('Two reads differ - press again (check IR wiring)',1);
 lsP=s.ls;ldP=s.ld;lmP=s.lm;lpP=s.lp;prevL=s.learn}
async function genOtp(){const j=await api('/api/otp/gen',{});if(j.ok){$('otpBox').textContent=j.otp;$('otpBox').hidden=false;$('otpNote').hidden=false;tick()}}
async function revOtp(){const j=await api('/api/otp/revoke',{});if(j.ok){toast('OTP revoked');tick()}}
async function saveOtp(){const v=$('o_val').value*$('o_unit').value;
 const j=await api('/api/cfg',{otpLen:$('o_len').value,otpValidSec:v,otpMax:$('o_max').value});if(j.ok){toast('OTP settings saved');loadCfg()}}
async function chgAcc(){if($('a1').value!==$('a2').value)return toast('Passwords do not match',1);
 const j=await api('/api/pass/access',{apw:$('a1').value,mpw:$('a3').value});if(j.ok){toast('Access password updated');['a1','a2','a3'].forEach(i=>$(i).value='')}}
async function learn(i){const j=await api('/api/ir/learn',{k:i});if(j.ok)toast(i>=0?'Press the remote button now (20 s)':'Learning cancelled')}
async function toggleTest(){await api('/api/ir/test',{on:testOn?0:1});tick()}
async function saveLock(){const j=await api('/api/cfg',{lockType:$('k_type').value,servoLocked:$('k_sl').value,servoUnlocked:$('k_su').value,autoRelock:$('k_ar').value});if(j.ok){toast('Saved');loadCfg()}}
async function lockAct(a){const j=await api('/api/lock',{action:a});if(j.ok)toast(a=='close'?'Locking':'Unlocking')}
async function saveTime(){const j=await api('/api/cfg',{unlockSec:$('m_u').value,solSec:$('m_s').value});if(j.ok){toast('Timing saved');loadCfg()}}
async function saveWifi(){const j=await api('/api/wifi',{ssid:$('w_s').value,wpass:$('w_p').value,mpw:$('w_m').value});if(j.ok){toast('Saved. Restart to apply');$('w_m').value='';$('w_p').value=''}}
async function chgMaster(){const j=await api('/api/pass/master',{mpw:$('p_o').value,npw:$('p_n').value});if(j.ok){toast('Master password changed');T='';showAuth()}}
async function restart(){await api('/api/restart',{});toast('Restarting... reconnect in a few seconds')}
async function factory(){if(!confirm('Erase ALL settings and passwords?'))return;const j=await api('/api/reset',{mpw:$('r_m').value});if(j.ok){toast('Resetting...');T=''}}
async function loadLogs(){const j=await api('/api/logs');if(!j.ok)return;
 $('logT').innerHTML=j.logs.map(l=>{const a=j.up-l.t;return`<tr><td>${dur(a)} ago</td><td></td></tr>`}).join('');
 const rows=$('logT').rows;j.logs.forEach((l,i)=>rows[i].cells[1].textContent=l.e);
 if(!j.logs.length)$('logT').innerHTML='<tr><td>No events</td></tr>'}
buildUI();
showAuth();
</script></body></html>)HTML";

// ======================= PIN MAP (NodeMCU label -> GPIO) =======================
#define PIN_IR     14   // D5  IR receiver OUT
#define PIN_SERVO  12   // D6  servo signal
#define PIN_SOL    13   // D7  solenoid MOSFET gate (10k pulldown to GND)
#define PIN_BUZ    16   // D0  buzzer via NPN transistor
#define PIN_SDA     4   // D2  LCD I2C SDA
#define PIN_SCL     5   // D1  LCD I2C SCL
#define PIN_RESET   0   // D3  FLASH button: hold 8 s while running = factory reset

#define CFG_MAGIC      0x5AC30002UL
#define SESSION_MS     300000UL   // 5 min idle session timeout
#define LOG_SIZE       32
#define COOLDOWN_MS    2000UL     // anti repeated-unlock window after relock
#define IR_MAX_FAILS   5
#define IR_LOCKOUT_MS  30000UL
#define WEB_MAX_FAILS  5
#define WEB_LOCKOUT_MS 60000UL
#define LEARN_MS       20000UL    // IR learn mode timeout

// ======================= GLOBALS =======================
Config cfg;
Otp otp;
ESP8266WebServer server(80);
DNSServer dns;
IPAddress apIP(192, 168, 4, 1);
IRrecv irrecv(PIN_IR, 1024, 15, true);   // big buffer; 15 ms timeout so NEC repeat frames are NOT merged into the key frame
decode_results irRes;
Servo sv;
LiquidCrystal_I2C* lcd = nullptr;
char jb[2600];                       // shared JSON buffer (single threaded)

// ---- events / log ----
enum : uint8_t {
  EV_BOOT, EV_OK_PW, EV_OK_OTP, EV_DENIED, EV_OTP_GEN, EV_OTP_EXP, EV_OTP_REV,
  EV_PW_CHG, EV_MPW_CHG, EV_IR_CFG, EV_OPEN, EV_CLOSE, EV_LOGIN, EV_LOGIN_FAIL,
  EV_LOCKOUT, EV_SETTINGS, EV_RECOVER, EV_WIFI, EV_FACTORY
};
const char* const EVN[] = {
  "System boot", "Access granted (password)", "Access granted (OTP)", "Access denied",
  "OTP generated", "OTP expired", "OTP revoked", "Access password changed",
  "Master password changed", "Remote configuration updated", "Lock opened", "Lock closed",
  "Admin login", "Admin login failed", "Lockout (too many failures)", "Settings saved",
  "Config corrupted - reset", "Wi-Fi settings changed", "Factory reset"
};
const char* const KEYN[13] = {"0","1","2","3","4","5","6","7","8","9","Enter","Clear","Cancel"};
LogE logs[LOG_SIZE];
uint8_t logHead = 0, logCnt = 0;
uint8_t lastAcc = 0; uint32_t lastAccT = 0; bool hasLast = false;

// ---- buzzer ----
const uint16_t PT_OK[] = {90};
const uint16_t PT_KEY[] = {20};
const uint16_t PT_ERR[] = {150, 100, 150, 100, 150};
const uint16_t PT_GEN[] = {70, 70, 70};
const uint16_t PT_OPEN[] = {60};
const uint16_t PT_CLOSE[] = {60, 60, 60};
const uint16_t PT_WARN[] = {300, 150, 300};
const uint16_t PT_SYS[] = {600, 200, 100, 100, 600};
const Pat P_OK = {PT_OK, 1}, P_KEY = {PT_KEY, 1}, P_ERR = {PT_ERR, 5}, P_GEN = {PT_GEN, 3};
const Pat P_OPEN = {PT_OPEN, 1}, P_CLOSE = {PT_CLOSE, 3}, P_WARN = {PT_WARN, 3}, P_SYS = {PT_SYS, 5};
const Pat* bp = nullptr; uint8_t bi = 0; uint32_t bnext = 0;

// ---- LCD ----
char lc[2][17];
char m1[17], m2[17];
uint32_t msgUntil = 0;
bool lcdDirty = true;

// ---- lock ----
bool isOpen = false;
uint32_t openAt = 0, cooldownUntil = 0;

// ---- IR ----
int8_t learnIdx = -1; uint32_t learnUntil = 0;
uint16_t learnSaved = 0, learnDup = 0;     // counters so the web UI can report results
char lastProto[14] = "";
uint32_t learnPend = 0, learnPendAt = 0;   // 1st read waiting for confirmation
uint16_t learnMis = 0, irBad = 0;         // mismatch counter / overflow (dropped) frames
bool testMode = false; uint32_t testUntil = 0;
uint32_t lastCode = 0, lastCodeT = 0, lastAcceptMs = 0; bool hasCode = false;
char ent[9]; uint8_t entLen = 0; uint32_t entAt = 0;
uint8_t irFails = 0; uint32_t irLockUntil = 0;

// ---- web session ----
char tok[33]; bool sess = false; uint32_t sessAt = 0;
uint8_t webFails = 0; uint32_t webLockUntil = 0;
uint32_t restartAt = 0;
bool cfgRecovered = false;

// ======================= UTIL =======================
uint32_t crc32(const uint8_t* d, size_t n) {
  uint32_t c = 0xFFFFFFFF;
  while (n--) { c ^= *d++; for (int i = 0; i < 8; i++) c = (c >> 1) ^ (0xEDB88320UL & (-(int32_t)(c & 1))); }
  return ~c;
}
void rnd(uint8_t* o, size_t n) { for (size_t i = 0; i < n; i++) o[i] = RANDOM_REG32 & 0xFF; }
bool ctEq(const uint8_t* a, const uint8_t* b, size_t n) { uint8_t d = 0; for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i]; return d == 0; }
void hashPw(const uint8_t* salt, const char* pw, uint8_t* out) {
  br_sha256_context c; br_sha256_init(&c);
  br_sha256_update(&c, salt, 8); br_sha256_update(&c, pw, strlen(pw));
  br_sha256_out(&c, out);
}
bool timeUp(uint32_t t) { return (int32_t)(millis() - t) >= 0; }

void logEv(uint8_t e) {
  logs[logHead].t = millis() / 1000; logs[logHead].e = e;
  logHead = (logHead + 1) % LOG_SIZE; if (logCnt < LOG_SIZE) logCnt++;
  if (e == EV_OK_PW || e == EV_OK_OTP || e == EV_DENIED) { lastAcc = e; lastAccT = millis() / 1000; hasLast = true; }
}

// ======================= BUZZER =======================
void buzz(const Pat& p) { bp = &p; bi = 0; digitalWrite(PIN_BUZ, HIGH); bnext = millis() + p.d[0]; }
void buzzTick() {
  if (!bp || !timeUp(bnext)) return;
  bi++;
  if (bi >= bp->n) { digitalWrite(PIN_BUZ, LOW); bp = nullptr; return; }
  digitalWrite(PIN_BUZ, (bi & 1) ? LOW : HIGH);
  bnext = millis() + bp->d[bi];
}

// ======================= CONFIG STORAGE =======================
void cfgSave() { cfg.crc = crc32((uint8_t*)&cfg, sizeof(cfg) - 4); EEPROM.put(0, cfg); EEPROM.commit(); }
void cfgDefaults() {
  memset(&cfg, 0, sizeof(cfg));
  cfg.magic = CFG_MAGIC; cfg.configured = 0; cfg.passLen = 6; cfg.lockType = 0;
  cfg.servoLocked = 0; cfg.servoUnlocked = 90; cfg.autoRelock = 1;
  cfg.otpLen = 6; cfg.otpMax = 1; cfg.unlockSec = 30; cfg.solSec = 5; cfg.otpValidSec = 3600;
  snprintf(cfg.ssid, sizeof(cfg.ssid), "SmartAccess-%06X", ESP.getChipId());
  strlcpy(cfg.wpass, "SmartAccess", sizeof(cfg.wpass));
  rnd(cfg.accSalt, 8); hashPw(cfg.accSalt, "123456", cfg.accHash);   // default access pw, must be changed in setup
  rnd(cfg.masterSalt, 8);
}
bool cfgLoad() {
  EEPROM.begin(sizeof(Config) + 8);
  EEPROM.get(0, cfg);
  if (cfg.magic != CFG_MAGIC || cfg.crc != crc32((uint8_t*)&cfg, sizeof(cfg) - 4)) {
    cfgDefaults(); cfgSave(); return false;
  }
  return true;
}

// ======================= LCD =======================
void lcdInit() {
  uint8_t addr = 0;
  Wire.beginTransmission(0x27); if (Wire.endTransmission() == 0) addr = 0x27;
  else { Wire.beginTransmission(0x3F); if (Wire.endTransmission() == 0) addr = 0x3F; }
  if (!addr) return;                      // no LCD found: firmware still works
  lcd = new LiquidCrystal_I2C(addr, 16, 2);
  lcd->init(); lcd->backlight(); lcd->clear();
}
void lcdLine(uint8_t r, const char* s) {
  char b[17]; uint8_t i = 0;
  for (; i < 16 && s[i]; i++) b[i] = s[i];
  for (; i < 16; i++) b[i] = ' ';
  b[16] = 0;
  if (memcmp(b, lc[r], 17) == 0) return;
  memcpy(lc[r], b, 17);
  if (lcd) { lcd->setCursor(0, r); lcd->print(b); }
}
void say(const char* a, const char* b, uint16_t ms) {
  strlcpy(m1, a, 17); strlcpy(m2, b, 17); msgUntil = millis() + ms; lcdDirty = true;
}

// ======================= OTP =======================
const char* otpStatus() {
  if (!otp.exists) return "None";
  if (otp.revoked) return "Revoked";
  if (otp.uses >= otp.maxUses) return "Used";
  if (otp.expLogged || (millis() - otp.createdMs) >= otp.validMs) return "Expired";
  return "Active";
}
void otpTick() {
  if (otp.exists && !otp.revoked && otp.uses < otp.maxUses && !otp.expLogged && (millis() - otp.createdMs) >= otp.validMs) {
    otp.expLogged = true; logEv(EV_OTP_EXP);
  }
}

// ======================= LOCK =======================
uint32_t openDurMs() { return (uint32_t)(cfg.lockType ? cfg.solSec : cfg.unlockSec) * 1000UL; }
bool autoRelockOn() { return cfg.lockType == 1 || cfg.autoRelock; }   // solenoid coil never stays on
void driveLock(bool open) {
  if (cfg.lockType == 0) {
    digitalWrite(PIN_SOL, LOW);
    if (!sv.attached()) sv.attach(PIN_SERVO, 500, 2400);
    sv.write(open ? cfg.servoUnlocked : cfg.servoLocked);
  } else {
    if (sv.attached()) sv.detach();
    digitalWrite(PIN_SOL, open ? HIGH : LOW);
  }
}
bool doUnlock(bool force) {
  if (isOpen) return false;
  if (!force && !timeUp(cooldownUntil)) return false;
  driveLock(true); isOpen = true; openAt = millis(); logEv(EV_OPEN); return true;
}
void doLock() {
  if (!isOpen) return;
  driveLock(false); isOpen = false; cooldownUntil = millis() + COOLDOWN_MS; logEv(EV_CLOSE); buzz(P_CLOSE);
}
void lockTick() {
  if (isOpen && autoRelockOn() && (millis() - openAt) >= openDurMs()) doLock();
}
bool grant(bool viaOtp) {
  if (!doUnlock(false)) { say("Lock Busy", "Wait 2 Seconds", 1500); buzz(P_WARN); return false; }
  if (viaOtp) say("OTP Accepted", "Access Granted", 1200); else say("Access Granted", "Unlocking...", 1200);
  buzz(P_OK);
  return true;
}

// ======================= IR =======================
int8_t findKey(uint32_t c) { if (!c) return -1; for (int i = 0; i < 13; i++) if (cfg.irCodes[i] == c) return i; return -1; }
bool lockedOut() { return !timeUp(irLockUntil); }
void clearEnt() { entLen = 0; ent[0] = 0; }
void denyIr() {
  clearEnt(); logEv(EV_DENIED); say("Access Denied", "Invalid Password", 2000); buzz(P_ERR);
  if (++irFails >= IR_MAX_FAILS) { irFails = 0; irLockUntil = millis() + IR_LOCKOUT_MS; logEv(EV_LOCKOUT); }
}
void submitEntry() {
  if (!entLen) return;
  uint8_t h[32];
  if (entLen == cfg.passLen) {
    hashPw(cfg.accSalt, ent, h);
    if (ctEq(h, cfg.accHash, 32)) { clearEnt(); irFails = 0; if (grant(false)) logEv(EV_OK_PW); return; }
  }
  if (otp.exists && entLen == otp.len) {
    hashPw(otp.salt, ent, h);
    if (ctEq(h, otp.hash, 32)) {
      otpTick();
      const char* st = otpStatus();
      clearEnt();
      if (!strcmp(st, "Active")) { irFails = 0; if (grant(true)) { otp.uses++; logEv(EV_OK_OTP); } return; }
      logEv(EV_DENIED);
      if (!strcmp(st, "Expired")) say("OTP Expired", "Generate New OTP", 2500); else say("OTP Invalid", st, 2000);
      buzz(P_WARN); return;
    }
  }
  denyIr();
}

// Normalise a decoded IR value into a stable 32-bit key code:
//  - RC5/RC6 toggle bit flips on every press, so mask it out
//  - values wider than 32 bit are folded instead of truncated
uint32_t irNormalize(const decode_results& r) {
  uint64_t v = r.value;
  if (r.decode_type == RC5) v &= ~0x800ULL;
  else if (r.decode_type == RC6) v &= ~0x10000ULL;
  return (uint32_t)v ^ (uint32_t)(v >> 32);
}

#define IR_DEBOUNCE_MS 200   // same code inside this window = bounce / held key

void irTick() {
  if (testMode && timeUp(testUntil)) testMode = false;
  if (learnIdx >= 0 && timeUp(learnUntil)) {
    learnIdx = -1; learnPend = 0; say("Learn Timeout", "Try Again", 1500); buzz(P_WARN);
  }
  if (entLen && millis() - entAt > 15000) clearEnt();
  if (!irrecv.decode(&irRes)) return;

  uint32_t code = irNormalize(irRes);
  bool rep = irRes.repeat, ovf = irRes.overflow;
  String pn = typeToString(irRes.decode_type);
  irrecv.resume();

  if (ovf) { irBad++; return; }
  if (rep || code == 0 || code == 0xFFFFFFFFUL) return;
  uint32_t now = millis();
  // Refresh the window on every identical frame so a held key never auto-repeats a digit.
  if (code == lastCode && now - lastAcceptMs < IR_DEBOUNCE_MS) { lastAcceptMs = now; return; }
  lastCode = code; lastAcceptMs = now; lastCodeT = now; hasCode = true;
  strlcpy(lastProto, pn.c_str(), sizeof(lastProto));

  if (learnIdx >= 0) {
    int8_t f = findKey(code);
    if (f >= 0 && f != learnIdx) {
      learnPend = 0; learnDup++; say("Key Already Used", "Press Other Key", 1500); buzz(P_WARN); return;
    }
    // Two-step confirmation: the same code must be read twice in a row.
    // A single noisy/corrupted read can never be saved as a key.
    if (!learnPend) {
      learnPend = code; learnPendAt = now; learnUntil = now + LEARN_MS;
      say("Press Same Key", "Again: Confirm", 3000); buzz(P_KEY); return;
    }
    if (learnPend != code || now - learnPendAt > 8000UL) {
      bool differ = (learnPend != code);
      learnPend = code; learnPendAt = now;
      if (differ) learnMis++;
      say("Reads Differ", "Press Again", 2000); buzz(P_WARN); return;
    }
    learnPend = 0;
    cfg.irCodes[learnIdx] = code; cfgSave(); logEv(EV_IR_CFG);
    learnIdx = -1; learnSaved++;
    say("Settings Saved", "Successfully", 1500); buzz(P_OK);
    lastAcceptMs = millis();
    return;
  }
  if (testMode) return;
  int8_t k = findKey(code);
  if (k < 0) return;
  if (lockedOut()) { buzz(P_ERR); return; }
  entAt = millis(); msgUntil = millis(); lcdDirty = true;   // msgUntil: hide old message so '*' entry shows
  if (k <= 9) { if (entLen < 8) { ent[entLen++] = '0' + k; ent[entLen] = 0; } buzz(P_KEY); }
  else if (k == 10) submitEntry();
  else if (k == 11) { if (entLen) ent[--entLen] = 0; buzz(P_KEY); }
  else { clearEnt(); buzz(P_KEY); }
}

// ======================= LCD RENDER =======================
void lcdTick() {
  static uint32_t last = 0;
  if (!lcdDirty && millis() - last < 250) return;
  last = millis(); lcdDirty = false;
  char a[17], b[17]; uint32_t now = millis(); a[0] = b[0] = 0;
  if ((int32_t)(msgUntil - now) > 0) { strlcpy(a, m1, 17); strlcpy(b, m2, 17); }
  else if (learnIdx >= 0) { strcpy(a, "IR Learning Mode"); strcpy(b, "Press Remote Key"); }
  else if (testMode) { strcpy(a, "IR Test Mode"); strcpy(b, "Press Remote Key"); }
  else if (entLen) { strcpy(a, "Enter Password"); memset(b, '*', entLen); b[entLen] = 0; }
  else if (isOpen) {
    strcpy(a, "DOOR UNLOCKED");
    uint32_t el = now - openAt, d = openDurMs();
    if (autoRelockOn()) snprintf(b, 17, "Relock in: %lus", (unsigned long)(((el < d ? d - el : 0) + 999) / 1000));
    else strcpy(b, "Manual lock");
  }
  else if (lockedOut()) { strcpy(a, "Locked Out"); snprintf(b, 17, "Wait %lus", (unsigned long)((irLockUntil - now + 999) / 1000)); }
  else if (!cfg.configured) { strcpy(a, "Setup Required"); strcpy(b, "192.168.4.1"); }
  else {
    switch ((now / 3000) % 3) {
      case 0: strcpy(a, "Enter Password"); strcpy(b, "Using IR Remote"); break;
      case 1: strcpy(a, "WiFi AP Ready"); strcpy(b, "192.168.4.1"); break;
      default:
        if (!strcmp(otpStatus(), "Active")) {
          strcpy(a, "OTP Active");
          snprintf(b, 17, "Valid %lum", (unsigned long)(((otp.validMs - (now - otp.createdMs)) / 1000 + 59) / 60));
        } else { strcpy(a, "SMART ACCESS"); strcpy(b, "Locked"); }
    }
  }
  lcdLine(0, a); lcdLine(1, b);
}

// ======================= WEB HELPERS =======================
void sendJ(const char* s, int code) { server.sendHeader("Cache-Control", "no-store"); server.send(code, "application/json", s); }
void sendErr(const char* m, int code) { snprintf(jb, sizeof(jb), "{\"ok\":false,\"err\":\"%s\"}", m); sendJ(jb, code); }
void sendOk() { sendJ("{\"ok\":true}", 200); }

bool authed() {
  if (!sess) return false;
  if (millis() - sessAt > SESSION_MS) { sess = false; return false; }
  const String& t = server.header("X-Token");
  if (t.length() != 32 || !ctEq((const uint8_t*)t.c_str(), (const uint8_t*)tok, 32)) return false;
  sessAt = millis(); return true;
}
bool needAuth() {
  if (authed()) return true;
  server.send(401, "application/json", "{\"ok\":false,\"err\":\"auth\"}");
  return false;
}
void newSession() {
  uint8_t r[16]; rnd(r, 16);
  for (int i = 0; i < 16; i++) { tok[i * 2] = "0123456789abcdef"[r[i] >> 4]; tok[i * 2 + 1] = "0123456789abcdef"[r[i] & 15]; }
  tok[32] = 0; sess = true; sessAt = millis();
}
bool webLocked() { return !timeUp(webLockUntil); }
void webFail() {
  logEv(EV_LOGIN_FAIL); buzz(P_ERR);
  if (++webFails >= WEB_MAX_FAILS) { webFails = 0; webLockUntil = millis() + WEB_LOCKOUT_MS; logEv(EV_LOCKOUT); }
}
bool checkMaster(const char* pw) {
  if (!cfg.configured) return false;
  uint8_t h[32]; hashPw(cfg.masterSalt, pw, h);
  return ctEq(h, cfg.masterHash, 32);
}
// Fresh master-password check for sensitive operations (on top of the session)
bool needMaster() {
  if (webLocked()) { sendErr("Too many attempts. Wait 60s", 429); return false; }
  const String& p = server.arg("mpw");
  if (!checkMaster(p.c_str())) { webFail(); sendErr("Wrong master password", 200); return false; }
  webFails = 0; return true;
}
bool argInt(const char* n, long lo, long hi, long& out, bool& bad) {
  if (!server.hasArg(n)) return false;
  String s = server.arg(n); char* e; long v = strtol(s.c_str(), &e, 10);
  if (s.length() == 0 || *e || v < lo || v > hi) { bad = true; return false; }
  out = v; return true;
}
bool validDigits(const char* s, int lo, int hi) {
  int n = strlen(s); if (n < lo || n > hi) return false;
  for (int i = 0; i < n; i++) if (s[i] < '0' || s[i] > '9') return false;
  return true;
}
bool validText(const char* s, int lo, int hi, bool noQuote) {
  int n = strlen(s); if (n < lo || n > hi) return false;
  for (int i = 0; i < n; i++) {
    if (s[i] < 32 || s[i] > 126) return false;
    if (noQuote && (s[i] == '"' || s[i] == '\\')) return false;
  }
  return true;
}
void setAccessPw(const char* pw) {
  rnd(cfg.accSalt, 8); hashPw(cfg.accSalt, pw, cfg.accHash); cfg.passLen = strlen(pw);
}
void setMasterPw(const char* pw) { rnd(cfg.masterSalt, 8); hashPw(cfg.masterSalt, pw, cfg.masterHash); }

// ======================= WEB HANDLERS =======================
void hIndex() {
  server.sendHeader("Cache-Control", "no-store");
  server.sendHeader("X-Frame-Options", "DENY");
  server.send_P(200, "text/html", INDEX_HTML);
}
void hState() {
  snprintf(jb, sizeof(jb), "{\"configured\":%s,\"auth\":%s}", cfg.configured ? "true" : "false", authed() ? "true" : "false");
  sendJ(jb, 200);
}
void hSetup() {
  if (cfg.configured) { sendErr("Already configured", 200); return; }
  String m = server.arg("mpw"), a = server.arg("apw");
  if (!validText(m.c_str(), 8, 32, false)) { sendErr("Master password: 8-32 characters", 200); return; }
  if (!validDigits(a.c_str(), 4, 8)) { sendErr("Access password: 4-8 digits (IR remote has digits only)", 200); return; }
  if (a == "123456") { sendErr("Choose a different access password than the default", 200); return; }
  if (m == a) { sendErr("Master and access password must differ", 200); return; }
  setMasterPw(m.c_str()); setAccessPw(a.c_str()); cfg.configured = 1; cfgSave();
  logEv(EV_PW_CHG); newSession();
  say("Password Updated", "Successfully Saved", 2000); buzz(P_OK);
  snprintf(jb, sizeof(jb), "{\"ok\":true,\"token\":\"%s\"}", tok); sendJ(jb, 200);
}
void hLogin() {
  if (!cfg.configured) { sendErr("Setup required", 200); return; }
  if (webLocked()) { sendErr("Too many attempts. Wait 60s", 429); return; }
  String m = server.arg("mpw");
  if (!checkMaster(m.c_str())) { webFail(); sendErr("Wrong master password", 200); return; }
  webFails = 0; logEv(EV_LOGIN); newSession();
  snprintf(jb, sizeof(jb), "{\"ok\":true,\"token\":\"%s\"}", tok); sendJ(jb, 200);
}
void hLogout() { if (!needAuth()) return; sess = false; sendOk(); }

void hStatus() {
  if (!needAuth()) return;
  uint32_t now = millis();
  otpTick();
  const char* os = otpStatus();
  long orem = 0; if (!strcmp(os, "Active")) orem = (long)((otp.validMs - (now - otp.createdMs)) / 1000);
  long rem = 0;
  if (isOpen) { uint32_t el = now - openAt, d = openDurMs(); rem = autoRelockOn() ? (long)((el < d ? d - el : 0) / 1000) : -1; }
  char irs[14]; if (hasCode) snprintf(irs, sizeof(irs), "0x%lX", (unsigned long)lastCode); else irs[0] = 0;
  int8_t k = findKey(lastCode);
  const char* fn = !hasCode ? "none" : (k < 0 ? "unmapped" : KEYN[k]);
  snprintf(jb, sizeof(jb),
    "{\"ok\":true,\"up\":%lu,\"heap\":%u,\"ssid\":\"%s\",\"ip\":\"192.168.4.1\",\"clients\":%u,"
    "\"lock\":\"%s\",\"type\":%u,\"rem\":%ld,\"otp\":\"%s\",\"otpRem\":%ld,\"otpAge\":%lu,"
    "\"otpUses\":%u,\"otpMax\":%u,\"otpValid\":%lu,\"last\":\"%s\",\"lastAge\":%lu,"
    "\"irLast\":\"%s\",\"irLastAge\":%lu,\"irFn\":\"%s\",\"learn\":%d,\"test\":%u,"
    "\"ls\":%u,\"ld\":%u,\"irProto\":\"%s\",\"lp\":%u,\"lm\":%u,\"bad\":%u}",
    (unsigned long)(now / 1000), ESP.getFreeHeap(), cfg.ssid, WiFi.softAPgetStationNum(),
    isOpen ? "UNLOCKED" : "LOCKED", cfg.lockType, rem, os, orem,
    (unsigned long)(otp.exists ? (now - otp.createdMs) / 1000 : 0), otp.uses, otp.maxUses,
    (unsigned long)(otp.validMs / 1000), hasLast ? EVN[lastAcc] : "",
    (unsigned long)(hasLast ? now / 1000 - lastAccT : 0), irs,
    (unsigned long)(hasCode ? (now - lastCodeT) / 1000 : 0), fn, learnIdx, testMode ? 1 : 0,
    learnSaved, learnDup, lastProto, learnPend ? 1 : 0, learnMis, irBad);
  sendJ(jb, 200);
}
void hCfgGet() {
  if (!needAuth()) return;
  int n = snprintf(jb, sizeof(jb),
    "{\"ok\":true,\"lockType\":%u,\"servoLocked\":%u,\"servoUnlocked\":%u,\"autoRelock\":%u,"
    "\"unlockSec\":%u,\"solSec\":%u,\"otpLen\":%u,\"otpValidSec\":%lu,\"otpMax\":%u,\"passLen\":%u,\"ssid\":\"%s\",\"codes\":[",
    cfg.lockType, cfg.servoLocked, cfg.servoUnlocked, cfg.autoRelock, cfg.unlockSec, cfg.solSec,
    cfg.otpLen, (unsigned long)cfg.otpValidSec, cfg.otpMax, cfg.passLen, cfg.ssid);
  for (int i = 0; i < 13; i++) {
    if (cfg.irCodes[i]) n += snprintf(jb + n, sizeof(jb) - n, "%s\"0x%lX\"", i ? "," : "", (unsigned long)cfg.irCodes[i]);
    else n += snprintf(jb + n, sizeof(jb) - n, "%s\"\"", i ? "," : "");
  }
  snprintf(jb + n, sizeof(jb) - n, "]}");
  sendJ(jb, 200);
}
void hCfgPost() {
  if (!needAuth()) return;
  bool bad = false; long v; Config n = cfg;
  if (argInt("lockType", 0, 1, v, bad)) n.lockType = v;
  if (argInt("servoLocked", 0, 180, v, bad)) n.servoLocked = v;
  if (argInt("servoUnlocked", 0, 180, v, bad)) n.servoUnlocked = v;
  if (argInt("autoRelock", 0, 1, v, bad)) n.autoRelock = v;
  if (argInt("unlockSec", 1, 3600, v, bad)) n.unlockSec = v;
  if (argInt("solSec", 1, 60, v, bad)) n.solSec = v;
  if (argInt("otpLen", 4, 8, v, bad)) n.otpLen = v;
  if (argInt("otpValidSec", 30, 86400, v, bad)) n.otpValidSec = v;
  if (argInt("otpMax", 1, 10, v, bad)) n.otpMax = v;
  if (bad) { sendErr("Value out of range", 200); return; }
  int d = (int)n.servoLocked - (int)n.servoUnlocked; if (d < 0) d = -d;
  if (n.lockType == 0 && d < 10) { sendErr("Servo angles must differ by 10+ degrees", 200); return; }
  bool mech = n.lockType != cfg.lockType || n.servoLocked != cfg.servoLocked || n.servoUnlocked != cfg.servoUnlocked;
  if (mech && isOpen) doLock();      // go to secure state with the OLD mechanism first
  cfg = n; cfgSave(); logEv(EV_SETTINGS);
  if (mech) driveLock(false);        // apply new mechanism's locked/safe state
  say("Settings Saved", "Successfully", 1500); buzz(P_OK);
  sendOk();
}
void hPassAccess() {
  if (!needAuth() || !needMaster()) return;
  String a = server.arg("apw");
  if (!validDigits(a.c_str(), 4, 8)) { sendErr("Access password: 4-8 digits", 200); return; }
  if (a == "123456") { sendErr("Default password not allowed", 200); return; }
  if (checkMaster(a.c_str())) { sendErr("Must differ from master password", 200); return; }
  setAccessPw(a.c_str()); cfgSave(); logEv(EV_PW_CHG);
  say("Password Updated", "Successfully Saved", 2000); buzz(P_OK);
  sendOk();
}
void hPassMaster() {
  if (!needAuth() || !needMaster()) return;
  String n = server.arg("npw");
  if (!validText(n.c_str(), 8, 32, false)) { sendErr("New master password: 8-32 characters", 200); return; }
  uint8_t h[32]; hashPw(cfg.accSalt, n.c_str(), h);
  if (ctEq(h, cfg.accHash, 32)) { sendErr("Must differ from access password", 200); return; }
  setMasterPw(n.c_str()); cfgSave(); logEv(EV_MPW_CHG); sess = false;   // force re-login
  say("Password Updated", "Successfully Saved", 2000); buzz(P_OK);
  sendOk();
}
void hWifi() {
  if (!needAuth() || !needMaster()) return;
  String s = server.arg("ssid"), p = server.arg("wpass");
  if (!validText(s.c_str(), 1, 32, true)) { sendErr("SSID: 1-32 printable chars, no quotes", 200); return; }
  if (p.length() && !validText(p.c_str(), 8, 32, false)) { sendErr("Wi-Fi password: empty (open) or 8-32 chars", 200); return; }
  strlcpy(cfg.ssid, s.c_str(), sizeof(cfg.ssid)); strlcpy(cfg.wpass, p.c_str(), sizeof(cfg.wpass));
  cfgSave(); logEv(EV_WIFI);
  sendOk();
}
void hOtpGen() {
  if (!needAuth()) return;
  char code[9];
  for (uint8_t i = 0; i < cfg.otpLen; i++) code[i] = '0' + (RANDOM_REG32 % 10);
  code[cfg.otpLen] = 0;
  memset(&otp, 0, sizeof(otp));
  rnd(otp.salt, 8); hashPw(otp.salt, code, otp.hash);
  otp.len = cfg.otpLen; otp.createdMs = millis(); otp.validMs = cfg.otpValidSec * 1000UL;
  otp.maxUses = cfg.otpMax; otp.exists = true;
  logEv(EV_OTP_GEN); say("OTP Generated", "See Dashboard", 2000); buzz(P_GEN);
  snprintf(jb, sizeof(jb), "{\"ok\":true,\"otp\":\"%s\"}", code);
  sendJ(jb, 200);
  memset(code, 0, sizeof(code)); memset(jb, 0, 32);
}
void hOtpRevoke() {
  if (!needAuth()) return;
  if (strcmp(otpStatus(), "Active")) { sendErr("No active OTP", 200); return; }
  otp.revoked = true; logEv(EV_OTP_REV); buzz(P_WARN); sendOk();
}
void hIrLearn() {
  if (!needAuth()) return;
  bool bad = false; long v;
  if (!argInt("k", -1, 12, v, bad)) { sendErr("Bad key", 200); return; }
  learnIdx = (int8_t)v; testMode = false; learnPend = 0;
  if (learnIdx >= 0) { learnUntil = millis() + LEARN_MS; say("IR Learning Mode", "Press Remote Key", 1000); }
  lcdDirty = true; sendOk();
}
void hIrTest() {
  if (!needAuth()) return;
  testMode = server.arg("on") == "1"; if (testMode) { learnIdx = -1; testUntil = millis() + 60000UL; hasCode = false; }
  lcdDirty = true; sendOk();
}
void hLock() {
  if (!needAuth()) return;
  String a = server.arg("action");
  if (a == "open" || a == "test") {
    if (isOpen) { sendErr("Already unlocked", 200); return; }
    if (!doUnlock(false)) { sendErr("Cooldown - retry in 2s", 200); return; }
    buzz(P_OPEN); say("DOOR UNLOCKED", "Web command", 1500); sendOk();
  } else if (a == "close") {
    if (!isOpen) { sendErr("Already locked", 200); return; }
    doLock(); sendOk();
  } else sendErr("Bad action", 200);
}
void hLogs() {
  if (!needAuth()) return;
  int n = snprintf(jb, sizeof(jb), "{\"ok\":true,\"up\":%lu,\"logs\":[", (unsigned long)(millis() / 1000));
  for (uint8_t i = 0; i < logCnt; i++) {
    int idx = (logHead + LOG_SIZE - 1 - i) % LOG_SIZE;
    if (n > (int)sizeof(jb) - 90) break;
    n += snprintf(jb + n, sizeof(jb) - n, "%s{\"t\":%lu,\"e\":\"%s\"}", i ? "," : "", (unsigned long)logs[idx].t, EVN[logs[idx].e]);
  }
  snprintf(jb + n, sizeof(jb) - n, "]}");
  sendJ(jb, 200);
}
void hRestart() { if (!needAuth()) return; sendOk(); restartAt = millis() + 800; }
void factoryReset() {
  logEv(EV_FACTORY); cfgDefaults(); cfgSave(); driveLock(false); say("Factory Reset", "Restarting...", 1500); lcdDirty = true; lcdTick();
  restartAt = millis() + 1200;
}
void hReset() {
  if (!needAuth() || !needMaster()) return;
  sendOk(); factoryReset();
}
void hNotFound() {          // captive portal: send everything to the dashboard
  server.sendHeader("Location", "http://192.168.4.1/", true);
  server.send(302, "text/plain", "");
}

// ======================= SETUP / LOOP =======================
void resetButtonTick() {
  static uint32_t since = 0;
  if (digitalRead(PIN_RESET) == LOW) {
    if (!since) since = millis();
    else if (millis() - since > 8000UL) { since = 0; factoryReset(); }
    else if (millis() - since > 2000UL) say("Hold to Reset", "Release=Cancel", 400);
  } else since = 0;
}

void setup() {
  // 1) Safe state FIRST: solenoid off, buzzer off
  pinMode(PIN_SOL, OUTPUT); digitalWrite(PIN_SOL, LOW);
  pinMode(PIN_BUZ, OUTPUT); digitalWrite(PIN_BUZ, LOW);
  pinMode(PIN_RESET, INPUT_PULLUP);
  Serial.begin(115200);
  Wire.begin(PIN_SDA, PIN_SCL);
  lcdInit();
  say("SMART ACCESS", "System Starting", 1500); lcdTick();

  cfgRecovered = !cfgLoad();
  driveLock(false);                          // always boot into the secured state

  WiFi.persistent(false);
  WiFi.mode(WIFI_AP);
  WiFi.softAPConfig(apIP, apIP, IPAddress(255, 255, 255, 0));
  WiFi.softAP(cfg.ssid, strlen(cfg.wpass) >= 8 ? cfg.wpass : nullptr, 1, 0, 4);
  dns.setErrorReplyCode(DNSReplyCode::NoError);
  dns.start(53, "*", apIP);

  irrecv.enableIRIn();
  irrecv.setTolerance(30);                   // a bit more timing tolerance (Wi-Fi interrupt jitter)

  server.collectHeaders("X-Token");
  server.on("/", HTTP_GET, hIndex);
  server.on("/api/state", HTTP_GET, hState);
  server.on("/api/setup", HTTP_POST, hSetup);
  server.on("/api/login", HTTP_POST, hLogin);
  server.on("/api/logout", HTTP_POST, hLogout);
  server.on("/api/status", HTTP_GET, hStatus);
  server.on("/api/cfg", HTTP_GET, hCfgGet);
  server.on("/api/cfg", HTTP_POST, hCfgPost);
  server.on("/api/pass/access", HTTP_POST, hPassAccess);
  server.on("/api/pass/master", HTTP_POST, hPassMaster);
  server.on("/api/wifi", HTTP_POST, hWifi);
  server.on("/api/otp/gen", HTTP_POST, hOtpGen);
  server.on("/api/otp/revoke", HTTP_POST, hOtpRevoke);
  server.on("/api/ir/learn", HTTP_POST, hIrLearn);
  server.on("/api/ir/test", HTTP_POST, hIrTest);
  server.on("/api/lock", HTTP_POST, hLock);
  server.on("/api/logs", HTTP_GET, hLogs);
  server.on("/api/restart", HTTP_POST, hRestart);
  server.on("/api/reset", HTTP_POST, hReset);
  server.onNotFound(hNotFound);
  server.begin();

  logEv(EV_BOOT);
  if (cfgRecovered) { logEv(EV_RECOVER); say("Config Reset", "Setup Required", 3000); buzz(P_SYS); }
  else if (!cfg.configured) say("WiFi AP Ready", "192.168.4.1", 2500);
}

void loop() {
  dns.processNextRequest();
  server.handleClient();
  irTick();
  lockTick();
  otpTick();
  buzzTick();
  resetButtonTick(); 
  lcdTick();
  if (restartAt && timeUp(restartAt)) { delay(50); ESP.restart(); }
  yield();
}