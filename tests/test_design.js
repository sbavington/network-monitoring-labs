// Test the actual design-workflow functions without requiring a browser.
// Chromium E2E coverage is provided separately by browser_smoke.py.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const input=(value)=>({value:String(value)});
const rows=[
  [false,'SPAN',25,6],[true,'TAP',25,8],[true,'SPAN',10,3],
  [false,'SPAN',10,2],[true,'Virtual mirror',10,4]
].map(([checked,method,link,copy])=>({
  fields:{'.collect':{checked},'.method':input(method),'.link':input(link),'.copy':input(copy)},
  querySelector(s){return this.fields[s]}
}));
const el={
  work:{querySelectorAll(){return rows}},
  brokerCap:input(40),ndrCap:input(25),pcapCap:input(2),
  feeds:{innerHTML:'',insertAdjacentHTML(_,html){this.innerHTML+=html}},
  designResult:{innerHTML:''},submission:{textContent:''}
};
for(const k of ['contextTest','blind','lossTest','fail','bypass','notes'])el[k]=input('');
let exported,clicks=0;
const ctx=vm.createContext({
  document:{getElementById:id=>el[id],createElement(){return {click(){clicks++}}}},
  URL:{createObjectURL(blob){exported=blob;return 'blob:test'},revokeObjectURL(){}},
  Blob,setTimeout:fn=>fn(),console,localStorage:{getItem(){return '[]'}}
});
const source=fs.readFileSync(path.join(__dirname,'../ui/app.js'),'utf8');
const init=source.lastIndexOf("api('/api/labs').then");assert(init>0);
vm.runInContext(source.slice(0,init),ctx);
const evaluate=cmd=>vm.runInContext(cmd,ctx);
(async()=>{
  evaluate('updateDesign()');assert.match(el.designResult.innerHTML,/15 Gbps peak packet copies/);assert.match(el.designResult.innerHTML,/capacity check passes/);
  rows[4].fields['.method'].value='Flow telemetry only';evaluate('updateDesign()');
  assert.match(el.feeds.innerHTML,/Flow export: Virtual east-west/);assert.match(el.designResult.innerHTML,/11 Gbps peak packet copies/);
  el.ndrCap.value='1';evaluate('updateDesign()');assert.match(el.designResult.innerHTML,/insufficient/);
  el.ndrCap.value='25';rows[4].fields['.copy'].value='31';evaluate('updateDesign()');assert.match(el.designResult.innerHTML,/Check link and copy rates/);
  rows[4].fields['.copy'].value='4';rows[4].fields['.method'].value='Virtual mirror';
  evaluate('exportDesign()');assert.equal(JSON.parse(await exported.text()).self_review_complete,false);
  for(const k of ['contextTest','blind','lossTest','fail','bypass'])el[k].value='Synthetic evidence: '+k;
  evaluate('exportDesign()');const report=JSON.parse(await exported.text());assert.equal(report.self_review_complete,true);assert.equal(report.modeled.rate,15);assert.equal(clicks,2);
  console.log('PASS Lab 10: correct flow export, packet-copy rates, failure validation, incomplete and complete JSON export');
})().catch(err=>{console.error(err);process.exitCode=1});
