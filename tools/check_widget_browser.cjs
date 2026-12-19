#!/usr/bin/env node
'use strict';
// Actual AMD widget inside synthetic light/dark amoCRM shells. No live SDK acceptance.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const {chromium} = require(process.env.BRIDGE_PLAYWRIGHT || 'playwright');

async function clearSelection(page) {
  await page.evaluate(() => {
    window.getSelection().removeAllRanges();
    document.querySelectorAll('input[type="text"]').forEach(el => el.setSelectionRange(0,0));
    if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
  });
}

async function contrast(page, state, rows) {
  await page.waitForTimeout(180); // Let authored background transitions settle.
  const result = await page.evaluate(() => {
    const root = document.querySelector('.machine-bridge-widget');
    function rgb(value) { const a=value.match(/[\d.]+/g).map(Number); return [a[0],a[1],a[2],a.length>3?a[3]:1]; }
    function lum(a) { const x=a.slice(0,3).map(v=>{v/=255;return v<=.04045?v/12.92:((v+.055)/1.055)**2.4;});return .2126*x[0]+.7152*x[1]+.0722*x[2]; }
    function ratio(a,b) {const x=lum(a),y=lum(b);return (Math.max(x,y)+.05)/(Math.min(x,y)+.05);}
    function backdrop(el) {const layers=[];for(let n=el;n;n=n.parentElement){const a=rgb(getComputedStyle(n).backgroundColor);if(a[3]>0)layers.push(a);if(a[3]===1)break;}return layers.reverse().reduce((b,a)=>b.map((v,i)=>a[i]*a[3]+v*(1-a[3])),[255,255,255]);}
    const checks=[];
    root.querySelectorAll('h2,p,legend,label,strong,span,button,a,select,option,input.mbw-code,input.mbw-grant-token').forEach(el=>{
      if(el.closest('[hidden]'))return;
      const visible=el.getClientRects().length>0 || el.tagName==='OPTION';
      if(!visible || !(el.textContent.trim() || el.value))return;
      const style=getComputedStyle(el), weight=parseInt(style.fontWeight,10)||400, size=parseFloat(style.fontSize);
      const threshold=size>=24||(size>=18.667&&weight>=700)?3:4.5;
      checks.push({element:el.className||el.tagName,ratio:ratio(rgb(style.color),backdrop(el)),threshold,foreground:style.color,background:backdrop(el)});
    });
    const radio=root.querySelector('input[type="radio"]');
    if(radio){const selected=getComputedStyle(radio);checks.push({element:'radio-accent',ratio:ratio(rgb(selected.accentColor),backdrop(root)),threshold:3});}
    const focused=root.querySelector(':focus-visible');
    if(focused){const style=getComputedStyle(focused);checks.push({element:'focus-outline',ratio:ratio(rgb(style.outlineColor),backdrop(root)),threshold:3});}
    return {theme:root.dataset.mbwTheme,checks,selection:window.getSelection().toString()};
  });
  assert.equal(result.selection,'','Contrast evidence must not depend on selected text');
  for(const row of result.checks) assert.ok(row.ratio>=row.threshold,`${state}: ${JSON.stringify(row)}`);
  rows.push({state,theme:result.theme,min_text_ratio:Math.min(...result.checks.filter(x=>x.threshold===4.5).map(x=>x.ratio)),checks:result.checks});
}

async function main() {
  const repo=path.resolve(__dirname,'..'), source=path.join(repo,'widget');
  const output=path.resolve(process.argv[2]||path.join(repo,'docs/preview/widget-0.6.3'));
  fs.mkdirSync(output,{recursive:true});
  const server=http.createServer((req,res)=>{
    const file=new URL(req.url,'http://localhost').pathname;
    if(!/^\/(preview\.html|preview-adapter\.js|script\.js|style\.css|i18n\/(ru|en)\.json|images\/logo_main\.png)$/.test(file)){res.writeHead(404);res.end();return;}
    res.setHeader('Content-Type',({'.html':'text/html; charset=utf-8','.js':'text/javascript','.css':'text/css','.json':'application/json','.png':'image/png'})[path.extname(file)]);
    res.end(fs.readFileSync(path.join(source,file)));
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  let browser;
  const rows=[],failures=[],external=[];
  try {
    const base=`http://127.0.0.1:${server.address().port}`;
    browser=await chromium.launch({headless:true,...(process.env.BRIDGE_CHROMIUM?{executablePath:process.env.BRIDGE_CHROMIUM}:{})});
    for(const theme of ['light','dark'])for(const width of [1440,390]){
      const name=`${theme}-${width}`, language=width===390?'en':'ru';
      const context=await browser.newContext({viewport:{width,height:1100},colorScheme:theme==='dark'?'light':'dark'});
      await context.addInitScript(()=>{
        const Native=window.MutationObserver;
        window.previewThemeObservers=[];
        window.MutationObserver=class extends Native{
          constructor(callback){super(callback);this.record={active:true,observed:[]};window.previewThemeObservers.push(this.record);}
          observe(target,options){this.record.observed.push({tag:target.tagName,options});super.observe(target,options);}
          disconnect(){this.record.active=false;super.disconnect();}
        };
      });
      const page=await context.newPage();
      page.on('pageerror',e=>failures.push(e.message));
      await page.route('**/*',route=>{if(!route.request().url().startsWith(base+'/')){external.push(route.request().url());return route.abort();}return route.continue();});
      await page.goto(base+'/preview.html');
      await page.locator('.mbw-request').waitFor();
      await page.locator('#preview-theme').selectOption(theme);
      if(language==='en')await page.locator('#preview-language').selectOption(language);
      await page.waitForFunction(t=>document.querySelector('.machine-bridge-widget').dataset.mbwTheme===t,theme);
      assert.equal(await page.evaluate(()=>matchMedia('(prefers-color-scheme: dark)').matches),theme==='light');
      const native=await page.locator('.native-header,.native-sidebar,.native-footer').evaluateAll(nodes=>nodes.map(n=>n.outerHTML));
      await clearSelection(page);await contrast(page,`${name}-initial`,rows);
      await page.screenshot({path:path.join(output,`${name}-initial.png`),fullPage:true});
      if(theme==='dark'&&width===1440)await page.locator('main').screenshot({path:path.join(source,'images/tour.png')});
      await page.locator('.mbw-request').click();
      assert.equal(await page.evaluate(()=>previewRequests.length),0);
      assert.equal(await page.locator('.mbw-currency').evaluate(el=>el===document.activeElement),true);
      await contrast(page,`${name}-currency-error-focus`,rows);
      await page.locator('.mbw-currency').selectOption('RUB');
      await page.locator('.mbw-currency').focus();await page.keyboard.press('Tab');
      assert.equal(await page.locator('.mbw-request').evaluate(el=>el===document.activeElement),true);
      await page.mouse.move(0,0);await page.keyboard.down('Space');
      await contrast(page,`${name}-keyboard-active`,rows);
      assert.equal(await page.locator('.mbw-request').evaluate(el=>el.matches(':active')&&!el.matches(':hover')),true);
      await page.screenshot({path:path.join(output,`${name}-active.png`),fullPage:true});
      await page.keyboard.up('Space');
      assert.equal(await page.locator('.mbw-currency').isDisabled(),true);
      await contrast(page,`${name}-waiting-disabled`,rows);
      await page.screenshot({path:path.join(output,`${name}-waiting.png`),fullPage:true});
      await page.locator('.mbw-self-hosted .mbw-result').waitFor({state:'visible'});
      const request=await page.evaluate(()=>previewRequests[0]);
      assert.equal(request.url,'https://amo.kurzemnek.ru/widget/pairing');assert.equal(request.type,'POST');assert.equal(request.contentType,'application/json');assert.equal(request.dataType,'json');
      assert.deepEqual(JSON.parse(request.data),{currency:'RUB',mode:'self_hosted'});
      assert.ok((await page.locator('.mbw-code').inputValue()).length>=32);
      await clearSelection(page);await contrast(page,`${name}-success-code`,rows);
      await page.screenshot({path:path.join(output,`${name}-code.png`),fullPage:true});
      await page.locator('.mbw-copy').hover();await contrast(page,`${name}-copy-hover`,rows);
      await page.evaluate(()=>Object.defineProperty(navigator,'clipboard',{value:undefined,configurable:true}));
      await page.locator('.mbw-copy').click();
      assert.equal(await page.locator('.mbw-code').evaluate(el=>el===document.activeElement&&el.selectionStart===0&&el.selectionEnd===el.value.length),true);
      await clearSelection(page);await contrast(page,`${name}-copy-fallback`,rows);
      for(const scenario of ['network','auth','invalid','short']){
        await page.locator('#preview-scenario').selectOption(scenario);await page.locator('.mbw-request').click();
        if(scenario==='short'){
          await page.locator('.mbw-self-hosted .mbw-result').waitFor({state:'visible'});await page.locator('.mbw-self-hosted .mbw-result').waitFor({state:'hidden',timeout:6000});
          assert.equal(await page.locator('.mbw-code').inputValue(),'');assert.equal(await page.locator('.mbw-copy').isDisabled(),true);
        }else{await page.locator('.mbw-status-error').waitFor();assert.equal(await page.locator('.mbw-self-hosted .mbw-result').isVisible(),false);}
        await clearSelection(page);await contrast(page,`${name}-${scenario}`,rows);
        assert.equal(await page.locator('.mbw-request').isDisabled(),false);
      }
      await page.screenshot({path:path.join(output,`${name}-error.png`),fullPage:true});
      assert.deepEqual(await page.locator('.native-header,.native-sidebar,.native-footer').evaluateAll(nodes=>nodes.map(n=>n.outerHTML)),native);
      assert.equal(await page.locator('#native-rating').isVisible(),true);
      await page.locator('#native-save').click();assert.ok((await page.locator('#preview-native-status').innerText()).includes('Штатное'));
      assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
      // Change the host theme without remounting the widget or following the OS preference.
      await page.locator('#preview-theme').selectOption(theme==='dark'?'light':'dark');
      await page.waitForFunction(t=>document.querySelector('.machine-bridge-widget').dataset.mbwTheme===t,theme==='dark'?'light':'dark');
      await clearSelection(page);await contrast(page,`${name}-host-theme-changed`,rows);
      await page.screenshot({path:path.join(output,`${name}-theme-changed.png`),fullPage:true});
      const observers=await page.evaluate(()=>previewThemeObservers.filter(x=>x.observed.some(o=>o.options.attributeFilter&&o.options.attributeFilter.includes('data-amocrm-theme'))));
      assert.equal(observers.filter(x=>x.active).length,1);
      assert.ok(observers.every(x=>x.observed.every(o=>o.options.attributes&&!o.options.subtree&&!o.options.childList&&o.options.attributeFilter.length>0)));
      await page.evaluate(()=>previewWidget.callbacks.destroy());
      assert.equal(await page.evaluate(()=>previewThemeObservers.filter(x=>x.active&&x.observed.some(o=>o.options.attributeFilter&&o.options.attributeFilter.includes('data-amocrm-theme'))).length),0);
      assert.equal(await page.locator('.machine-bridge-widget').count(),0);
      await context.close();
    }
    assert.deepEqual(failures,[]);assert.deepEqual(external,[]);
    const result={ok:true,version:'0.6.3',environment:'actual-AMD-widget-in-synthetic-native-light-dark-shells',live_amocrm_sdk:false,
      viewport_widths:[1440,390],languages:['ru','en'],host_themes:['light','dark'],operating_system_theme_opposite_host:true,
      scenarios:['unselected-text-contrast','currency-required','keyboard-focus-active-without-hover','loading-disabled','success-code','copy-hover-fallback','native-save-preserved','network','auth','invalid','expiry','host-theme-change','observer-cleanup'],
      contrast_runs:rows.length,min_normal_text_ratio:Math.min(...rows.map(r=>r.min_text_ratio)),contrast:rows,external_requests:external.length,page_errors:failures.length,
      tour_bytes:fs.statSync(path.join(source,'images/tour.png')).size};
    assert.ok(result.tour_bytes<=300000);
    fs.writeFileSync(path.join(output,'browser.json'),JSON.stringify(result,null,2)+'\n');
    process.stdout.write(JSON.stringify({...result,contrast:undefined})+'\n');
  }finally{try{if(browser)await browser.close();}finally{await new Promise(resolve=>server.close(resolve));}}
}
main().catch(error=>{process.stderr.write(error.stack+'\n');process.exitCode=1;});
