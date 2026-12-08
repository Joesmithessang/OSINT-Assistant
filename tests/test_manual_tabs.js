const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const script = fs.readFileSync(path.join(__dirname, '../web/app.js'), 'utf8');
const code = script.slice(script.indexOf('function openManualTabs('), script.indexOf("$('openManualTabs').addEventListener"));
const sources = [
  {id:'urlscan', label:'urlscan.io', link:{url:'https://urlscan.io/#example.org', direct:true}},
  {id:'bluecoat', label:'Symantec', link:{url:'https://sitereview.bluecoat.com/', direct:false}}
];
function check(allowed) {
  const rows = [];
  const targets = [];
  const container = {replaceChildren(){rows.length = 0;}, append(row){rows.push(row);}, prepend(row){rows.unshift(row);}};
  const context = {URL, $:() => container,
    element:(tag,text) => ({tag,text}),
    addLink:(row,url,label) => {row.url = url; row.label = label;},
    window:{open:() => {
      if (targets.length >= allowed) return null;
      const target = {opener:'original', location:{replace(url){target.url = url;}},close(){}};
      targets.push(target); return target;
    }}};
  vm.createContext(context);
  vm.runInContext(code,context);
  context.openManualTabs(sources,['urlscan','bluecoat'],'tabsHint');
  assert.equal(rows.length,3);
  assert.match(rows[1].label,/Open scan form/);
  assert.match(rows[2].label,/Symantec/);
  assert.equal(rows[2].url,sources[1].link.url);
  for (const target of targets) assert.equal(target.opener,null);
  if (allowed < 2) assert.match(rows[0].text,new RegExp('Opened ' + allowed + ' of 2'));
  else assert.match(rows[0].text,/Opened 2 provider/);
  return context;
}
check(0); check(1); check(2);
console.log('3 manual-tab scenarios passed (all blocked, partially blocked, all opened)');
