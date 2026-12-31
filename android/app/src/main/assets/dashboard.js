'use strict';
// No HTML from the bridge is interpreted as markup. Only the paths below create SVGs.
const $ = id => document.getElementById(id);
const main = $('main');
function h(tag, cls, ...children) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  for (const child of children) if (child != null && child !== false) node.append(child);
  return node;
}
function replace(node, ...children) {
  node.textContent = '';
  node.append(...children);
}
const paths = {
  signal:'M9 12a3 3 0 1 0 6 0 3 3 0 1 0-6 0 M7 7a7 7 0 0 0 0 10 M17 7a7 7 0 0 1 0 10 M4 4a11 11 0 0 0 0 16 M20 4a11 11 0 0 1 0 16',
  overview:'M3 3h7v10H3z M14 3h7v6h-7z M3 17h7v4H3z M14 13h7v8h-7z',
  sites:'M3 4h18v6H3z M3 14h18v6H3z M7 7h1 M7 17h1',
  experiment:'M18 10a8 8 0 1 0-16 0 8 8 0 1 0 16 0 M16 16l6 6 M6.5 10l2.5 2.5 4.5-5',
  records:'M3 4h18v16H3z M7 8h10 M7 12h10 M7 16h6',
  reload:'M20 4v6h-6 M20 10a8 8 0 1 0 0 5', back:'M20 12H4 M11 5l-7 7 7 7',
  plus:'M12 4v16 M4 12h16', more:'M9 5l7 7-7 7',
  check:'M2 12h5l3-9 4 18 3-9h5', export:'M12 3v12 M7 10l5 5 5-5 M4 15v5h16v-5'
};
function svg(tag, attrs) {
  const node = document.createElementNS('http://www.w3.org/2000/svg',tag);
  Object.keys(attrs).forEach(k => node.setAttribute(k, attrs[k]));
  return node;
}
function icon(name, size=20) {
  const node = svg('svg',{width:size,height:size,viewBox:'0 0 24 24',fill:'none',stroke:'currentColor',
    'stroke-width':1.9,'stroke-linecap':'round','stroke-linejoin':'round','aria-hidden':true});
  node.append(svg('path',{d:paths[name]}));
  return node;
}
function button(text, click, cls='', symbol) {
  const node = h('button',cls,symbol && icon(symbol),text);
  node.type = 'button';
  node.onclick = click;
  return node;
}
function tool(label, symbol, click) {
  const node = button('',click,'plain square',symbol);
  node.setAttribute('aria-label',label);
  return node;
}
function select(options, current) {
  const el = h('select');
  for (const [value, label] of options) el.add(new Option(label,value,false,String(value) === String(current)));
  return el;
}
function input(placeholder, value='', max=1024, tag='input') {
  const el = h(tag);
  Object.assign(el, {placeholder, value, maxLength:max, autocomplete:'off', spellcheck:false});
  el.setAttribute('aria-label',placeholder);
  return el;
}
const group = (...nodes) => h('div','row',...nodes);
const actions = (...nodes) => h('div','actions',...nodes);
const card = (...nodes) => h('section','card',...nodes);
const title = (text,action,tag='h2') => h('div','title',h(tag,'',text),action);
const heading = (text,action) => title(text,action,'h1');
const note = text => h('p','sub',text);
const tag = (text, cls='') => h('span','tag '+cls,text);
const label = (text,el) => h('label','',text,el);
const fmt = (v,unit='') => v == null ? '—' : v + unit;
const when = time => time ? new Date(time).toLocaleString('zh-CN',{hour12:false}) : '未检测';
const metrics = rows => h('div','metrics',...rows.map(([key,val]) =>
  h('div','metric',h('small','',key),h('span','value',fmt(val)))));
const nav = {overview:'总览',sites:'站点',experiment:'实验',records:'判定记录'};
const tiers = {manual:'只手动',fast:'30 秒',normal:'1 分钟',slow:'5 分钟'};
const apis = {auto:'默认 Responses',chat:'Chat Completions',responses:'Responses'};
const keyState = s => s.has_key ? (s.key_available ? 'Key 仅本次进程可用' : '需重新填写 Key') : '未保存 Key';
const verdicts = Object.freeze({FALSIFIED:'已证伪',NOT_FALSIFIED:'本次未发现反证',INCONCLUSIVE:'证据不足',NOT_RUN:'未执行'});
const colors = {FALSIFIED:'bad',NOT_FALSIFIED:'',INCONCLUSIVE:'warn',NOT_RUN:''};
const verdict = s => s.experiment && s.experiment.report.verdict;
const isObject = value => value!==null && typeof value==='object' && !Array.isArray(value);
const isVerdict = value => typeof value==='string' && Object.prototype.hasOwnProperty.call(verdicts,value);
const reportFieldsRequired = ['claim','experiment_id','protocol','conditions','request_hash','response_hash',
  'observed_result','verdict','limitations','timestamp','rule_version','verdict_at_time'];
const reviewFieldsRequired = ['experiment_id','rule_version_at_time','verdict_at_time','rule_version','verdict','reviewed_at'];
function exactFields(value,fields) {
  return isObject(value) && Object.keys(value).length===fields.length &&
    fields.every(field=>Object.prototype.hasOwnProperty.call(value,field));
}
const isDecisive = value => value==='FALSIFIED' || value==='NOT_FALSIFIED';
function hasObservation(value) {
  if (Array.isArray(value)) return value.some(hasObservation);
  if (isObject(value)) return Object.values(value).some(hasObservation);
  return typeof value==='string' ? !!value.trim() :
    typeof value==='boolean' || (typeof value==='number' && Number.isFinite(value));
}
function hasDecisiveEvidence(report) {
  const observed=report.observed_result;
  return ['request_hash','response_hash'].every(field=>typeof report[field]==='string' && /^[0-9a-f]{64}$/.test(report[field])) &&
    isObject(observed) && observed.executed!==false &&
    Object.keys(observed).some(field=>field!=='executed' && hasObservation(observed[field]));
}
function validReport(report) {
  return exactFields(report,reportFieldsRequired) && isVerdict(report.verdict) &&
    isVerdict(report.verdict_at_time) && report.verdict===report.verdict_at_time &&
    (!isDecisive(report.verdict) || hasDecisiveEvidence(report));
}
function validReview(result,original) {
  return exactFields(result,reviewFieldsRequired) && isVerdict(result.verdict) && isVerdict(result.verdict_at_time) &&
    result.experiment_id===original.experiment_id && result.rule_version_at_time===original.rule_version &&
    result.verdict_at_time===original.verdict_at_time && typeof result.rule_version==='string' && !!result.rule_version.trim() &&
    Number.isSafeInteger(result.reviewed_at) && result.reviewed_at>=0 &&
    (result.verdict==='NOT_RUN')===(result.verdict_at_time==='NOT_RUN') &&
    (result.rule_version!==result.rule_version_at_time || result.verdict===result.verdict_at_time || result.verdict==='INCONCLUSIVE') &&
    (!isDecisive(result.verdict) || hasDecisiveEvidence(original));
}
function validEntry(entry) {
  return isObject(entry) && validReport(entry.report) && Array.isArray(entry.reviews) &&
    entry.reviews.every(result=>validReview(result,entry.report));
}
function validSnapshot(value) {
  const legacy = row => row===null || (isObject(row) && row.record_kind==='legacy_score' &&
    (row.legacy_label===null || ['clean','suspicious','likely_fake','error'].includes(row.legacy_label)) &&
    !['verdict','verdict_at_time','confirmed_fake','trusted_pool_eligible','identity_status'].some(key=>Object.prototype.hasOwnProperty.call(row,key)));
  if (!isObject(value) || !Array.isArray(value.sites) ||
      !exactFields(value.verdict_counts,Object.keys(verdicts)) ||
      !Object.values(value.verdict_counts).every(count=>Number.isSafeInteger(count) && count>=0)) return false;
  if (!value.sites.every(row=>isObject(row) && (row.experiment===null || validEntry(row.experiment)) &&
      (row.experiments===undefined || (Array.isArray(row.experiments) && row.experiments.every(validEntry))) &&
      legacy(row.legacy_score) && (row.legacy_scores===undefined ||
      (Array.isArray(row.legacy_scores) && row.legacy_scores.every(legacy))))) return false;
  const counts={};
  Object.keys(verdicts).forEach(key=>{counts[key]=0;});
  let without=0;
  for (const row of value.sites) {
    if (row.experiment===null) without++;
    else counts[row.experiment.report.verdict]++;
  }
  return value.total===value.sites.length && value.without_experiment===without &&
    Object.keys(verdicts).every(key=>counts[key]===value.verdict_counts[key]);
}
const site = id => data.sites.find(s => s.id===id);
let data = null, route = {page:'overview'}, historyStack = [], pending = null, visible = false;
let filter = '', search = '', messageTimer, refreshNeeded = false;
function notice(text) {
  clearTimeout(messageTimer);
  $('notice').textContent = text;
  $('notice').hidden = false;
  messageTimer = setTimeout(()=> $('notice').hidden=true,4300);
}
function send(action, args={}) {
  if (pending) { if (action==='read') refreshNeeded=true; else if (action!=='poll') notice('上一项操作仍在进行'); return; }
  pending = Object.assign({},args,{action});
  const progress = {check:'查询目录中…',all:'正在检测全部站点…',save:'正在保存站点…',experiment:'正在采样，请稍候…',read:'读取本机记录…'};
  $('progress').textContent = progress[action] || '正在处理…';
  $('progress').hidden = action==='poll' || action==='report';
  try { Beacon.post(JSON.stringify(pending)); }
  catch (_) { window.beaconResult('{"ok":false,"error":"本机服务不可用"}'); }
}
function read() { send('read',route.id ? {id:route.id} : {}); }
window.beaconResult = raw => {
  const req = pending;
  pending = null;
  $('progress').hidden = true;
  if (!req) return;
  let result;
  try {
    result = JSON.parse(raw);
    if (!isObject(result) || (req.action==='read' && result.ok && !validSnapshot(result.data))) throw new Error();
  } catch (_) {
    refreshNeeded=false;
    const error='实验记录格式不正确，请重新读取本机数据。';
    notice(error);
    if (!data) replace(main,card(h('h2','','未能打开本机数据'),note(error),actions(button('重试',read))));
    return;
  }
  if (!result.ok && !result.cancelled) {
    notice(result.error);
    if (!data) replace(main,card(h('h2','','未能打开本机数据'),note(result.error),actions(button('重试',read))));
  } else if (result.ok) {
    if (result.message) notice(result.message);
    if (req.action==='read') {
      data = result.data;
      if (route.id && !site(route.id)) route={page:'sites'};
      if (!refreshNeeded && route.page!=='edit') render();
    } else if (req.action==='save') {
      route={page:'detail',id:result.id}; historyStack=[{page:'sites'}]; refreshNeeded=true;
    } else if (req.action==='delete') {
      route={page:'sites'}; historyStack=[]; refreshNeeded=true;
    } else if (req.action==='experiment') {
      route={page:'experiment',id:req.id,model:req.model}; refreshNeeded=true;
    } else if (req.action==='poll') {
      if (result.changed && route.page!=='edit' && route.page!=='experiment' && !editing()) refreshNeeded=true;
    } else if (req.action!=='export') refreshNeeded=true;
  }
  if (refreshNeeded) { refreshNeeded=false; read(); }
};
function editing() { return /INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName); }
window.beaconVisible = value => {
  if (value && !visible && data && !pending && route.page!=='edit' && route.page!=='experiment') read();
  visible = value;
};
setInterval(()=>{
  if (!visible || document.hidden || !data || pending) return;
  if (data.sites.some(s => s.poll_tier!=='manual' && !s.blocked)) send('poll');
},5000);
function go(page, id, extra={}, push=true) {
  if (push) historyStack.push(route); else historyStack=[];
  if (page==='experiment' && !id && data.sites.length) id=data.sites[0].id;
  route=Object.assign({page,id},extra);
  openPage();
}
function openPage() {
  window.scrollTo(0,0);
  if (['detail','experiment'].includes(route.page) && route.id && !site(route.id).models) read();
  else render();
}
window.beaconBack = () => {
  if (!data || (!historyStack.length && route.page==='overview')) return false;
  route=historyStack.pop() || {page:'overview'};
  openPage();
  return true;
};
function render() {
  const page=route.page;
  const back = !nav[page] || historyStack.length;
  const logo = h('div','brand grow',h('span','logo',icon('signal',24)),'Relay Beacon');
  replace($('header'),...(back?[tool('返回','back',window.beaconBack)]:[]),logo);
  if (page!=='edit') $('header').append(tool('刷新本机记录','reload',read),button('添加',()=>go('edit'),'primary','plus'));
  replace($('nav'),...Object.keys(nav).map(k=>button(nav[k],()=>go(k,null,{},false),
    k===(nav[page]?page:'sites')?'active':'',k)));
  main.textContent='';
  ({overview,sites,detail,experiment,records,edit})[page](site(route.id));
}
function empty() {
  return h('section','card empty',icon('signal',43),h('h2','','添加第一个站点'),
    note('输入 HTTPS API 地址，即可查看延迟、模型目录和可用率。'),
    button('添加站点',()=>go('edit'),'primary','plus'),actions(button('从 config.json 导入',()=>send('import'),'plain')));
}
function health(c) {
  if (!c) return tag('未检测');
  if (c.online) return tag(c.count?'在线':'在线 · 空目录',c.count?'ok':'warn');
  const state={timeout:'超时',invalid_response:'响应异常',http_error:'接口异常',network_error:'连接失败'};
  return tag(c.status===401?'鉴权失败':c.status===403?'拒绝访问':state[c.state] || '异常','bad');
}
function verdictTag(value) {
  if (value==null) return tag('无实验记录');
  if (!isVerdict(value)) throw new Error('实验记录格式不正确');
  return tag(value+' · '+verdicts[value],colors[value]);
}
function driftTag(d) {
  if (d.level==='watch') return tag('留意','warn');
  if (d.missing_watch_count) return tag('关注缺失','warn');
  if (d.added_count || d.removed_count) return tag('目录变更');
  return tag(d.baseline?'首次基线':'无告警');
}
function delta(d) {
  return '新增 '+d.added_count+' · 移除 '+d.removed_count+' · 关注缺失 '+d.missing_watch_count;
}
function siteLink(s, ...children) {
  const b=button('',()=>go('detail',s.id),'item');
  b.append(...children,icon('more',16));
  return b;
}
function overview() {
  const a=data;
  const track=h('div','track',...a.sites.map(s=>h('i',!s.checks.length?'':s.checks[0].online?'up':'down')));
  main.append(heading('监控总览',tag('本机记录')),
    h('section','hero',group(h('div','grow',h('div','sub','在线站点'),h('strong','',String(a.online)),h('span','total',' / '+a.total)),
      h('div','right',h('div','sub','平均延迟'),h('span','total',fmt(a.avg_latency_ms)+' ms'))),track,
      metrics([['异常',a.abnormal],['未检测',a.unchecked],['访问受限',a.restricted],['无实验记录',a.without_experiment]])));
  if (!a.total) { main.append(empty()); return; }
  main.append(actions(button('全部检测',()=>send('all'),'primary','check'),button('导出报告',()=>send('report'),'','export')));
  const order={watch:0,none:1};
  const alerts=a.sites.filter(s=>{
    const d=s.drift;
    return d.level!=='none' || d.added_count || d.removed_count || d.missing_watch_count;
  }).sort((a,b)=>order[a.drift.level]-order[b.drift.level]);
  const tally=a.drift_watches+' 留意 · '+a.changed_sites+' 站目录变更';
  main.append(title('目录变化',tag(tally,a.drift_watches?'warn':'')));
  const entries=alerts.map(s=>{
    const d=s.drift;
    const changes=d.added_count || d.removed_count || d.missing_watch_count;
    return siteLink(s,h('div','grow',group(h('b','grow',s.name),driftTag(d)),
      d.level!=='none' ? note(d.reasons.join(' · ')) : null,
      changes ? h('small','',delta(d)) : null));
  });
  main.append(card(...(entries.length ? entries : [note('当前没有目录变更或漂移告警。')])));
  main.append(title('站点状态',button('全部 '+a.total+' 站',()=>go('sites'),'plain','sites')),
    card(...a.sites.slice(0,5).map(s=>{
      const c=s.checks[0];
      return siteLink(s,h('div','grow',h('b','',s.name),h('small','',fmt(c && c.latency_ms,' ms')+' · 可用率 '+fmt(s.availability,'%'))),health(c));
    })));
  main.append(title('最新实验',button('判定记录',()=>go('records'),'plain')),
    card(...Object.keys(verdicts).map(v=>group(verdictTag(v),h('span','',String(a.verdict_counts[v])))),
      note('每站只计最新一条实验。历史评分不参与判定；本次未发现反证不能证明声明成立。')));
}
function configPanel() {
  return card(h('details','',h('summary','','配置文件 · config.json'),
    note('导入名称、HTTPS 地址与关注模型，按名称和地址去重。导入后手动补填 Key。文件上限 100 KB。'),
    note('导出不含 Key 和历史，默认关闭探测。'),actions(button('导入站点',()=>send('import')),button('导出配置',()=>send('export')))));
}
function checkButton(s) {
  const b=button(s.blocked?'仅可查看':'立即检测',()=>send('check',{id:s.id}),'primary','check');
  b.disabled=s.blocked;
  return b;
}
function experimentButton(s) { return button('证伪实验',()=>go('experiment',s.id),'','experiment'); }
function trend(checks) {
  const bar=h('div','track');
  bar.setAttribute('aria-label','最近 '+checks.length+' 轮，由旧到新');
  for (const c of checks.slice().reverse()) bar.append(h('i',c.online?'up':'down'));
  return bar;
}
function siteCard(s) {
  const c=s.checks[0];
  const link=siteLink(s,h('div','grow',h('h2','',s.name),h('small','mono',s.base_url)),health(c));
  link.className='link';
  return card(link,h('div','tags',verdictTag(verdict(s)),driftTag(s.drift),s.has_key&&tag(keyState(s))),
    metrics([['延迟',fmt(c&&c.latency_ms,' ms')],['可用率',fmt(s.availability,'%')],['模型',c&&c.catalog_valid?c.count:null]]),
    c && trend(s.checks),note(when(c&&c.checked_at)+' · '+tiers[s.poll_tier]+(s.auto_minutes?' · 后台 '+s.auto_minutes+' 分钟':'')),
    c && c.message && note(c.message),
    s.drift.level!=='none' && note(s.drift.reasons.join(' · ')),
    (s.drift.added_count || s.drift.removed_count || s.drift.missing_watch_count) ? note(delta(s.drift)) : null,
    actions(checkButton(s),button('详情',()=>go('detail',s.id)),experimentButton(s)));
}
function sites() {
  main.append(heading('站点 · '+data.total, data.total && button('全部检测',()=>send('all'),'plain','check') || null));
  if (!data.total) { main.append(empty(),configPanel()); return; }
  const query=input('搜索站名、地址或关注模型',search);
  const list=h('div','grid');
  query.oninput=()=>{
    search=query.value;
    const matches=data.sites.filter(s=>[s.name,s.base_url,...s.watch_models].join(' ').toLowerCase().includes(search.trim().toLowerCase()));
    replace(list,...(matches.length?matches.map(siteCard):[card(note('没有匹配的站点。'))]));
  };
  query.oninput();
  main.append(query,configPanel(),list);
}
function edit(s) {
  const name=input('站点名称',s?s.name:'',60);
  const url=input('https://api.example.com/v1',s?s.base_url:'',500);
  url.inputMode='url'; url.autocapitalize='none';
  const watch=input('多个 ID 用逗号或换行分隔',s?s.watch_models.join(', '):'',1000,'textarea');
  const memo=input('可选，勿填凭据',s?s.note:'',200);
  const api=select(Object.entries(apis),s?s.api_type:'auto');
  const poll=select(Object.entries(tiers),s?s.poll_tier:'manual');
  const background=select([0,15,30,60,180,360,720,1440].map(n=>[n,n?n+' 分钟':'关闭']),s?s.auto_minutes:0);
  const check=h('input'); check.type='checkbox'; check.checked=!s;
  const presets=actions(...[['OpenHands','llm-proxy.app.all-hands.dev/v1'],['OpenRouter','openrouter.ai/api/v1']]
    .map(([n,u])=>button(n,()=>{name.value=n;url.value='https://'+u;})));
  function save() {
    if (!name.value.trim()) { name.focus(); return notice('请填写站点名称'); }
    if (!/^https:\/\/[^\s@?#\\]+$/i.test(url.value.trim())) { url.focus(); return notice('请输入 HTTPS 根地址，不能含凭据、查询或片段'); }
    send('save',{id:s?s.id:undefined,name:name.value.trim(),base_url:url.value.trim(),api_type:api.value,
      watch_models:watch.value,note:memo.value,poll_tier:poll.value,auto_minutes:Number(background.value),
      changed:!!s && s.base_url!==url.value.trim(),check_now:check.checked});
  }
  main.append(heading(s?'编辑站点':'添加站点'),card(!s&&presets,label('名称',name),label('HTTPS API 地址',url),
    note('下一步在系统密码框填写 Key。请核对域名，地址和备注中不要放凭据。'),
    label('实验接口',api),label('关注模型',watch),label('备注',memo)),
    card(h('h2','','自动复检'),label('前台复检 · 页面可见时',poll),label('后台复检 · 系统调度',background),
      note('只查模型目录，不自动运行实验。后台执行时间受网络和省电策略影响。'),
      h('label','',check,'保存后立即检测一次')),
    actions(button('取消',window.beaconBack),button('下一步 · 设置 Key',save,'primary')));
}
function catalogList(models, s) {
  const output=h('div');
  const query=input('搜索模型 ID');
  let limit=40;
  function show() {
    const found=models.filter(m=>m.toLowerCase().includes(query.value.trim().toLowerCase()));
    replace(output,...found.slice(0,limit).map(m=>s?
      group(h('div','mono grow model',m),button('实验',()=>go('experiment',s.id,{model:m}),'plain')):h('div','mono model',m)));
    if (!found.length) output.append(note('没有匹配的模型。'));
    if (found.length>limit) output.append(button('再显示 '+Math.min(40,found.length-limit)+' 个',()=>{limit+=40;show();},'plain block'));
  }
  query.oninput=()=>{limit=40;show();};show();
  return h('div','',models.length>8 && query,output);
}
function driftPanel(s) {
  const d=s.drift;
  const valid=s.checks.length && s.checks[0].catalog_valid;
  let comparison='等待首次有效目录';
  if (s.checks.length && !valid) comparison='本次未取得有效目录，不判定模型增删。';
  else if (d.baseline) comparison='已建立首次基线 · '+d.current_count+' 个模型';
  else if (d.since!=null) comparison='对比 '+when(d.since)+' 的目录 · '+d.previous_count+' → '+d.current_count+' 个模型';
  else if (valid) comparison='上一份目录已超出历史窗口';
  const panel=card(group(h('h2','grow','目录漂移'),driftTag(d)),
    note(comparison),...(d.level==='none'?[]:d.reasons.map(note)),valid ? note(delta(d)) : null);
  for (const [key,text] of [['added','新增'],['removed','移除'],['missing_watch','关注缺失']]) {
    if (d[key].length) panel.append(h('details','',h('summary','',text+' · '+d[key].length),catalogList(d[key])));
  }
  return panel;
}
function historyPanel(s) {
  const checks=s.checks;
  const panel=card(h('h2','','最近检测 · '+checks.length+' 轮'));
  const points=checks.slice().reverse().map((c,i)=>[i,c.latency_ms]).filter(p=>p[1]!=null);
  if (points.length>1) {
    const max=Math.max(1,...points.map(p=>p[1]));
    const line=svg('svg',{viewBox:'0 0 300 50',class:'spark',preserveAspectRatio:'none','aria-label':'延迟趋势'});
    line.append(svg('polyline',{points:points.map(([i,v])=>(i*298/(checks.length-1)+1)+','+(48-46*v/max)).join(' '),
      stroke:'#00756a','stroke-width':2,fill:'none'}));
    panel.append(line,note('延迟趋势 · 从旧到新 · 峰值 '+max+' ms'));
  }
  for (const c of checks) panel.append(h('div','item',h('div','grow',when(c.checked_at),note('HTTP '+fmt(c.status)+' · '+fmt(c.latency_ms,' ms')+' · '+c.attempts+' 次尝试'),c.message&&note(c.message)),health(c)));
  return panel;
}
function matrix(s) {
  const states={ok:'可用',blocked:'受限',error:'故障',unknown:'未测'};
  return card(h('h2','','接口能力矩阵'),...s.matrix.map(r=>h('div','item',h('div','grow',h('b','',r.endpoint),note(r.reason)),
    tag(states[r.state],({ok:'ok',blocked:'bad',error:'warn'})[r.state]))));
}
function detail(s) {
  const c=s.checks[0];
  main.append(heading(s.name,button('编辑',()=>go('edit',s.id),'plain')),
    card(group(h('span','mono grow',s.base_url),health(c)),s.note&&note(s.note),
      metrics([['延迟',fmt(c&&c.latency_ms,' ms')],['可用率',fmt(s.availability,'%')],['HTTP',c&&c.status]]),
      c&&trend(s.checks),note(when(c&&c.checked_at)),c&&c.message&&h('div','strip '+(c.online?'ok':'warn'),c.message),
      note('近 '+s.total_checks+' 轮 · 在线 '+s.online_checks+' · 非空目录 '+s.available_checks),
      note('前台 '+tiers[s.poll_tier]+' · 后台 '+(s.auto_minutes?s.auto_minutes+' 分钟':'关闭')+' · '+keyState(s)),
      s.blocked&&note('该主机受限，只可查看本机记录。'),actions(checkButton(s), experimentButton(s)),
      actions(button('导出本站报告',()=>send('report',{id:s.id}),'plain','export'))),
    experimentPanel(s),driftPanel(s),matrix(s),legacyPanel(s));
  const models=card(h('h2','','模型目录 · '+s.models.length),s.watch_models.length>0&&note('关注 '+s.watch_models.join('、')));
  if (!s.catalog_time) models.append(note('还没有有效的模型目录。'));
  else {
    if (!c.catalog_valid) models.append(h('div','strip warn','本次检测失败，以下为历史目录 · '+when(s.catalog_time)));
    models.append(s.models.length?catalogList(s.models,s):note('目录为空。'));
  }
  main.append(models);
  if (s.checks.length) main.append(historyPanel(s));
  main.append(card(h('h2','','站点管理'),actions(button('编辑与复检设置',()=>go('edit',s.id)),
    s.has_key&&button('清除 Key',()=>send('clear',{id:s.id}),'danger'),button('删除站点',()=>send('delete',{id:s.id}),'danger'))));
}
function experimentPanel(s, compact=false) {
  const entry=s.experiment;
  const panel=card(group(h('h2','grow',compact?s.name:'最新实验'),verdictTag(verdict(s))),
    note('只检验所记声明，不证明模型身份。访问受阻不等于造假。'));
  if (entry) panel.append(note(entry.model+' · '+when(entry.recorded_at)),h('p','',entry.report.claim),
    note('verdict_at_time：'+entry.report.verdict_at_time+' · 规则 '+entry.report.rule_version));
  else panel.append(note('无实验记录。历史评分保持独立，不能补成实验判定。'));
  if (s.blocked) panel.append(note('访问限制：仅可查看本机记录。'));
  if (compact) panel.append(actions(button('查看详情',()=>go('detail',s.id)),experimentButton(s)));
  return panel;
}
function records() {
  main.append(heading('判定记录'),note('每站展示最新一条实验，四态只适用于所记声明。无实验记录的站点不计入四态。'));
  if (!data.total) {main.append(empty());return;}
  const levels=Object.keys(verdicts);
  const bars=actions(...levels.map(k=>{
    const b=button(verdicts[k]+' '+data.verdict_counts[k],()=>{filter=filter===k?'':k;render();},filter===k?'primary':colors[k]);
    b.setAttribute('aria-pressed',String(k===filter));return b;
  }));
  const list=data.sites.filter(s=>!filter||verdict(s)===filter);
  main.append(bars,title(filter?verdicts[filter]:'全部站点',filter&&button('清除筛选',()=>{filter='';render();},'plain')),
    h('div','grid',...(list.length?list.map(s=>experimentPanel(s,true)):[card(note('此判定暂无记录。'))])));
}
function reportFields(report, fields) {
  const list=h('div');
  for (const key of fields) {
    const value=report[key];
    list.append(h('div','model',h('b','',key),h('p','mono',typeof value==='string'?value:JSON.stringify(value))));
  }
  return list;
}
function experimentRecord(entry, sid) {
  const r=entry.report;
  const body=h('div','',group(h('h3','grow',entry.model),verdictTag(r.verdict)),
    note(when(entry.recorded_at)+' · '+apis[entry.api_type]),
    h('h3','','声明与条件'),reportFields(r,['claim','experiment_id','protocol','conditions']),
    h('h3','','观察与判定'),reportFields(r,['observed_result','verdict','verdict_at_time']),
    h('h3','','证据完整性'),reportFields(r,['request_hash','response_hash','timestamp','rule_version']),
    h('h3','','结论边界'),reportFields(r,['limitations']),
    note(entry.access_limited?'本站明确限制客户端。访问限制不构成身份结论。':'本次未记录明确客户端限制。'),
    note(entry.credential_storage==='environment'?'Key 仅在本次进程环境中使用，文件只保存环境变量名。':
      entry.credential_storage==='android-keystore'?'历史记录使用 Keystore 密文；该凭据方式已停用。':'本次使用匿名请求。'),
    button('离线复核',()=>send('review',{id:sid,record_id:entry.id}),'plain'));
  if (entry.reviews.length) body.append(h('h3','','离线复核（另存）'),...entry.reviews.map(result=>
    note(when(result.reviewed_at)+' · verdict '+result.verdict+' · verdict_at_time '+result.verdict_at_time+
      ' · 原规则 '+result.rule_version_at_time+' · 复核规则 '+result.rule_version)));
  return body;
}
function legacyPanel(s) {
  const rows=s.legacy_scores || (s.legacy_score?[s.legacy_score]:[]);
  const panel=card(h('h2','','历史评分（已停用）'),
    note('原标签和旧分数只供查阅，不参与实验判定，不推断模型身份。'));
  if (!rows.length) panel.append(note('没有历史评分。'));
  for (const row of rows) panel.append(h('div','model',h('b','',row.model),
    note(when(row.recorded_at)+' · 旧分数 '+fmt(row.legacy_score)+' · 原标签 '+fmt(row.legacy_label))));
  return panel;
}
function experiment(s) {
  main.append(heading('证伪实验'));
  if (!s) {main.append(empty());return;}
  const picker=select(data.sites.map(r=>[r.id,r.name]),s.id);
  picker.onchange=()=>{route={page:'experiment',id:Number(picker.value)};openPage();};
  const model=input('输入具体模型 ID',route.model || (s.experiment && s.experiment.model) || s.watch_models[0] || s.models[0] || '');
  model.autocapitalize='none';
  model.oninput=()=>{route.model=model.value;};
  const choices=select([['','从目录选择模型'],...s.models.map(m=>[m,m])],'');
  choices.onchange=()=>{if(choices.value) route.model=model.value=choices.value;};
  const run=button('运行一次实验',()=>{
    if (!model.value.trim()) {model.focus();return notice('请输入具体模型 ID');}
    send('experiment',{id:s.id,model:model.value.trim()});
  },'primary block','experiment');
  run.disabled=s.blocked;
  main.append(card(label('站点',picker),note(s.base_url+' · '+apis[s.api_type]),
    s.models.length>0&&label('最近有效目录',choices),label('请求模型 ID',model),
    h('h2','','Token 加和'),note('声明：本次 usage 中输入量与输出量之和等于 total_tokens。缺项不补算，不独立分词。'),
    note('FALSIFIED 已证伪 · NOT_FALSIFIED 本次未发现反证 · INCONCLUSIVE 证据不足 · NOT_RUN 未执行。'),
    h('div','strip warn',s.blocked?'主机存在访问限制，只可查看历史。':'仅手动发送一次非流式推理请求，可能计费。默认 Responses；不重试、不切换接口。'),
    run,actions(button('查看站点详情',()=>go('detail',s.id),'plain'),button('导出报告',()=>send('report',{id:s.id}),'plain'))));
  if (s.experiments.length) {
    main.append(title('最近实验'),card(experimentRecord(s.experiments[0],s.id)));
    if (s.experiments.length>1) main.append(card(h('h2','','历史实验'),...s.experiments.slice(1).map(entry=>
      h('details','',h('summary','',entry.report.verdict+' · '+entry.model,h('div','tiny',when(entry.recorded_at))),experimentRecord(entry,s.id)))));
  } else main.append(experimentPanel(s));
  main.append(matrix(s),legacyPanel(s));
}
read();
