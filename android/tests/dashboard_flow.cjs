// Offline JS event wiring test. The Python test process handles real SQLite/bridge calls.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
class Element {
  constructor(tag) { this.tagName=tag.toUpperCase(); this.children=[]; this.value=''; }
  set textContent(value) { this.children=[value]; }
  get textContent() { return this.children.map(c=>c instanceof Element ? c.textContent : String(c)).join(''); }
  append(...items) { this.children.push(...items); }
  setAttribute(name,value) {this[name]=value;}
  add(opt) { if (opt.selected || !this.children.length) this.value=String(opt.value); this.append(opt); }
  focus() {document.activeElement=this;}
  *tree() {yield this; for(const c of this.children) if(c instanceof Element) yield* c.tree();}
}
const nodes=Object.fromEntries(['main','header','nav','progress','notice'].map(k=>[k,new Element(k)]));
const document={getElementById:id=>nodes[id],createElement:t=>new Element(t),createElementNS:(_,t)=>new Element(t),activeElement:nodes.main};
const store=[], window={scrollTo(){}};
let tick;
const context={document,window,Option:class {constructor(label,value,_,selected){Object.assign(this,{label,value,selected});}},
  Beacon:{post:raw=>store.push(JSON.parse(raw))},setInterval:cb=>{tick=cb;},setTimeout(){},clearTimeout(){}};
const source=fs.readFileSync(path.join(__dirname,'../app/src/main/assets/dashboard.js'),'utf8');
vm.runInNewContext(source,context);
function respond() {
  while (store.length) {
    const req=store.shift();
    fs.writeSync(1,JSON.stringify(req)+'\n');
    const buf=Buffer.alloc(4096), chunks=[];
    while (true) {
      const size=fs.readSync(0,buf,0,buf.length,null);
      assert(size>0,'bridge disconnected');
      chunks.push(Buffer.from(buf.subarray(0,size)));
      if(buf[size-1]===10) break;
    }
    const reply=Buffer.concat(chunks).toString();
    assert(!reply.includes('fake-credential-for-unit-test'));
    window.beaconResult(reply);
  }
}
function click(text,root='main') {
  const btn=[...nodes[root].tree()].find(el=>el.tagName==='BUTTON'&&el.textContent===text);
  assert(btn && !btn.disabled,'missing button '+text+' in '+nodes[root].textContent);
  btn.onclick();respond();
}
const contains=txt=>assert(nodes.main.textContent.includes(txt),txt+' absent from '+nodes.main.textContent);
const fields=tag=>[...nodes.main.tree()].filter(el=>el.tagName===tag);
respond();contains('添加第一个站点');click('添加站点');
const [name,url]=fields('INPUT');
name.value='测试站';url.value='http://relay.example/v1';click('下一步 · 设置 Key');
assert(nodes.notice.textContent.includes('HTTPS'));
url.value='https://relay.example/v1';fields('SELECT')[1].value='fast';
click('下一步 · 设置 Key');contains('接口能力矩阵');contains('首次基线');contains('100%');
contains('<img src=x>');assert.equal(fields('IMG').length,0);
window.beaconVisible(true);respond();tick();respond();
window.beaconVisible(false);tick();assert.equal(store.length,0);
click('立即检测');contains('本次检测失败');contains('50%');
click('立即检测');contains('66.7%');contains('新增 1 · 移除 1');
contains('历史评分（已停用）');contains('原标签 clean');
assert(!nodes.main.textContent.includes('可信池'));
click('证伪实验');click('运行一次实验');
contains('FALSIFIED · 已证伪');contains('verdict_at_time');contains('证据完整性');
click('离线复核');contains('离线复核（另存）');
click('运行一次实验');contains('NOT_FALSIFIED · 本次未发现反证');
click('运行一次实验');contains('INCONCLUSIVE · 证据不足');
click('运行一次实验');contains('NOT_RUN · 未执行');click('导出报告');
click('判定记录','nav');click('未执行 1');click('查看详情');
click('清除 Key');contains('未保存 Key');click('编辑');fields('INPUT')[0].value='改名';click('下一步 · 设置 Key');contains('改名');
click('总览','nav');contains('改名');contains('最新实验');click('导出报告');
click('站点','nav');click('详情');assert(window.beaconBack());respond();contains('配置文件');
click('详情');click('删除站点');contains('添加第一个站点');
