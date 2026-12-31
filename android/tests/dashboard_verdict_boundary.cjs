// Local DOM substitute. Input is a real SQLite dashboard snapshot from the Python test.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
class Element {
  constructor(tag) { this.tagName=tag.toUpperCase(); this.children=[]; this.value=''; }
  set textContent(value) { this.children=[value]; }
  get textContent() { return this.children.map(c=>c instanceof Element?c.textContent:String(c)).join(''); }
  append(...items) { this.children.push(...items); }
  setAttribute(name,value) { this[name]=value; }
  add(option) { if(option.selected || !this.children.length) this.value=String(option.value); this.append(option); }
}
const nodes=Object.fromEntries(['main','header','nav','progress','notice'].map(k=>[k,new Element(k)]));
const document={getElementById:id=>nodes[id],createElement:t=>new Element(t),createElementNS:(_,t)=>new Element(t),activeElement:nodes.main};
const requests=[], window={scrollTo(){}};
const context=vm.createContext({document,window,Option:class {constructor(label,value,_,selected){Object.assign(this,{label,value,selected});}},
  Beacon:{post:raw=>requests.push(JSON.parse(raw))},setInterval(){},setTimeout(){},clearTimeout(){}});
vm.runInContext(fs.readFileSync(path.join(__dirname,'../app/src/main/assets/dashboard.js'),'utf8'),context);
const original=JSON.parse(fs.readFileSync(0,'utf8'));
assert.equal(requests.shift().action,'read');
window.beaconResult(JSON.stringify({ok:true,data:original}));
vm.runInContext('go("experiment",1)',context);
assert(nodes.main.textContent.includes('NOT_FALSIFIED'));
const stable=nodes.main.textContent;
function rejectedSnapshot(change) {
  const data=JSON.parse(JSON.stringify(original));
  change(data);
  vm.runInContext('read()',context);
  assert.equal(requests.shift().action,'read');
  window.beaconResult(JSON.stringify({ok:true,data}));
  assert.equal(nodes.main.textContent,stable,'invalid snapshot must not replace the current page');
  assert(nodes.notice.textContent.includes('记录格式'),'show a fixed format error');
  assert(!nodes.main.textContent.includes('VERIFIED'));
}
function rejected(change) { rejectedSnapshot(data=>change(data.sites[0])); }
for(const value of ['VERIFIED','confirmed_fake','AUTHENTIC','PASSED','clean','likely_fake','suspicious','error',
                     '身份已确认','VERIFIED ','verified','constructor','__proto__',null,true,100,['VERIFIED']]) {
  for(const field of ['verdict','verdict_at_time']) {
    rejected(s=>{s.experiment.report[field]=value;});
    rejected(s=>{s.experiments[0].report[field]=value;});
    rejected(s=>{s.experiments[0].reviews=[{experiment_id:s.experiment.report.experiment_id,
      rule_version_at_time:s.experiment.report.rule_version,rule_version:s.experiment.report.rule_version,
      verdict_at_time:'NOT_FALSIFIED',verdict:'NOT_FALSIFIED',reviewed_at:123,[field]:value}];});
  }
}
rejected(s=>{s.experiment.report.verdict_at_time='FALSIFIED';});
for(const change of [data=>{data.verdict_counts.VERIFIED=1;},data=>{data.verdict_counts.NOT_FALSIFIED=true;},
                     data=>{delete data.verdict_counts.NOT_RUN;},data=>{data.verdict_counts.NOT_FALSIFIED++;},
                     data=>{data.verdict_counts.FALSIFIED++;},data=>{data.without_experiment++;},
                     data=>{data.total++;}]) rejectedSnapshot(change);
for(const change of [{request_hash:null},{response_hash:null},{request_hash:'a'.repeat(63)},
                     {observed_result:{}},{observed_result:{executed:true}},
                     {observed_result:{executed:false,value:1}},{observed_result:{empty:null}},
                     {observed_result:{empty:[]}}]) {
  rejected(s=>{Object.assign(s.experiment.report,change);});
  rejected(s=>{Object.assign(s.experiments[0].report,change);});
  for(const verdict of ['FALSIFIED','NOT_FALSIFIED']) {
    rejectedSnapshot(data=>{
      const s=data.sites[0];
      for(const r of [s.experiment.report,s.experiments[0].report]) {
        Object.assign(r,change,{verdict:'INCONCLUSIVE',verdict_at_time:'INCONCLUSIVE'});
      }
      data.verdict_counts.NOT_FALSIFIED=0;
      data.verdict_counts.INCONCLUSIVE=1;
      s.experiments[0].reviews=[{experiment_id:s.experiment.report.experiment_id,
        rule_version_at_time:s.experiment.report.rule_version,rule_version:'offline-next-version',
        verdict_at_time:'INCONCLUSIVE',verdict,reviewed_at:123}];
    });
  }
}
rejected(s=>{s.legacy_score={record_kind:'legacy_score',legacy_label:'VERIFIED'};});
rejected(s=>{s.legacy_scores=[{record_kind:'legacy_score',legacy_label:'AUTHENTIC'}];});
rejected(s=>{s.experiment.report.confirmed_fake=false;});
for(const change of [{experiment_id:'other'},{rule_version_at_time:'other'},{verdict_at_time:'FALSIFIED'},
                     {verdict:'FALSIFIED'},{verdict:'NOT_RUN'},{confirmed_fake:false},{score:100},{reviewed_at:true}]) {
  rejected(s=>{s.experiments[0].reviews=[Object.assign({experiment_id:s.experiment.report.experiment_id,
    rule_version_at_time:s.experiment.report.rule_version,rule_version:s.experiment.report.rule_version,
    verdict_at_time:'NOT_FALSIFIED',verdict:'NOT_FALSIFIED',reviewed_at:123},change)];});
}
vm.runInContext('read()',context);
assert.equal(requests.shift().action,'read');
window.beaconResult(JSON.stringify({ok:true,data:original}));
assert.equal(nodes.main.textContent,stable,'a valid snapshot can still be loaded after rejection');
const later=JSON.parse(JSON.stringify(original));
later.sites[0].experiments[0].reviews=[{experiment_id:later.sites[0].experiment.report.experiment_id,
  rule_version_at_time:later.sites[0].experiment.report.rule_version,rule_version:'offline-next-version',
  verdict_at_time:'NOT_FALSIFIED',verdict:'FALSIFIED',reviewed_at:123}];
vm.runInContext('read()',context);
assert.equal(requests.shift().action,'read');
window.beaconResult(JSON.stringify({ok:true,data:later}));
assert(nodes.main.textContent.includes('复核规则 offline-next-version'),'an evidenced later review remains visible');
assert.equal(vm.runInContext('data.verdict_counts.NOT_FALSIFIED',context),1,'reviews must not replace the original count');
assert.equal(vm.runInContext('data.verdict_counts.FALSIFIED',context),0);
console.log('dashboard verdict boundaries passed');
