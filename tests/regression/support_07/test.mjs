import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import {Parser, Lexer, Evaluator, data} from '@actions/expressions';
import {parse} from 'yaml';
const role = path.resolve(process.argv[2] || '../../..');
const kind = process.argv[3] || path.basename(import.meta.dirname || path.dirname(new URL(import.meta.url).pathname));
const always = {name:'always', minArgs:0, maxArgs:0, call:()=>new data.BooleanData(true)};
function value(x) {
  if (x === null || x === undefined) return new data.Null();
  if (typeof x === 'string') return new data.StringData(x);
  if (typeof x === 'boolean') return new data.BooleanData(x);
  return new data.Dictionary(...Object.entries(x).map(([key,v])=>({key,value:value(v)})));
}
function evaluate(expression, context) {
  expression = expression.replace(/^\$\{\{\s*|\s*\}\}$/g, '');
  const ast = new Parser(new Lexer(expression).lex().tokens, Object.keys(context), [always]).parse();
  return new Evaluator(ast, value(context), new Map([['always',always]])).evaluate().coerceString();
}
let failures = 0;
function check(name, actual, expected) {
 console.log(JSON.stringify({name,actual,expected,pass:actual===expected}));
 if (actual !== expected) failures++;
}
if (kind === 'support_02') {
 const workflow = parse(fs.readFileSync(path.join(role,'.github/workflows/export_badges_public.yml'),'utf8'));
 const job = Object.values(workflow.jobs).find(job=>job.uses);
 assert.ok(job?.if);
 for (const [event,ref,visibility,expected] of [
   ['push','devel','public','true'],['push','main','public','true'],
   ['workflow_dispatch','feature','public','true'],['push','feature','public','false'],
   ['pull_request','devel','public','false'],['push','main','private','false'],
   ['workflow_dispatch','main','private','false'],['push','main',null,'false']]) {
   const repository = visibility ? {visibility} : {};
   check(`${event}/${ref}/${visibility}`, evaluate(job.if,{github:{event_name:event,ref_name:ref,event:{repository}}}),expected);
 }
} else if (kind === 'support_07') {
 for (const file of ['main_pipeline_validation.yml','devel_pipeline_validation.yml']) {
  const workflow = parse(fs.readFileSync(path.join(role,'.github/workflows',file),'utf8'));
  const job = Object.values(workflow.jobs).find(job=>job.steps?.some(s=>s.run?.includes('tofu destroy')));
  const cleanup = job.steps.find(s=>s.run?.includes('tofu destroy'));
  for (const setting of [undefined,'','false','true','TRUE','unexpected']) {
   const debug = evaluate(job.env.ENABLE_DEBUG,{vars:setting===undefined?{}:{ENABLE_DEBUG:setting}});
   for (const status of ['success','failure','cancelled']) {
    check(`${file}/${setting}/${status}`,evaluate(cleanup.if,{env:{ENABLE_DEBUG:debug},job:{status}}),['true','TRUE'].includes(setting)?'false':'true');
   }
  }
 }
} else throw new Error(`Unknown test ${kind}`);
assert.equal(failures,0,`${failures} workflow-condition regressions`);
console.log('PASS');
