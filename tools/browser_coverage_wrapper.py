"""Opt-in Playwright Chromium page coverage, with no production instrumentation.
Run under the same Python as the browser test. No raw scripts are persisted."""
from pathlib import Path
import json, runpy, subprocess, sys
from playwright.sync_api import Browser, BrowserContext, Page, sync_playwright
ROOT=Path(__file__).resolve().parents[1]
output=Path(sys.argv[1]).resolve();test=Path(sys.argv[2]).resolve()
sys.argv=[str(test),*sys.argv[3:]];sys.path.insert(0,str(test.parent))
pages={};snapshots=[];errors=[]
# The Node mapper handles UTF-16 offsets correctly; Python never slices V8 ranges.
def flush(page):
    state=pages.get(page)
    if state is None:return
    session=state
    try:
        data=[]
        for script in session.send('Profiler.takePreciseCoverage')['result']:
            url=script.get('url','')
            if url.startswith(('chrome-extension:','chrome:','devtools:')):continue
            try:source=session.send('Debugger.getScriptSource',{'scriptId':script['scriptId']}).get('scriptSource','')
            except Exception:
                # A page navigation can remove obsolete script IDs; those ranges are
                # not credited. Collect before user-driven goto and close when possible.
                continue
            if len(source)>20 and ('function ' in source or '=>' in source):
                data.append({'source':source,'functions':script['functions']})
        if data:
            r=subprocess.run(['node',str(ROOT/'tools/browser-coverage-map.mjs')],input=json.dumps(data).encode(),capture_output=True,timeout=60,check=True)
            snap=json.loads(r.stdout)
            if snap['scripts']:snapshots.append(snap)
    except Exception as e:errors.append(str(e)[:300])
def attach(page):
    if page in pages:return page
    try:
        session=page.context.new_cdp_session(page)
        session.send('Debugger.enable');session.send('Profiler.enable');session.send('Profiler.startPreciseCoverage',{'callCount':True,'detailed':True})
        pages[page]=session
    except Exception as e:errors.append('Attach: '+str(e)[:300])
    return page
def close_pages(predicate):
    for p in list(pages):
        if predicate(p):
            flush(p);pages.pop(p,None)
browser_new=Browser.new_page;context_new=BrowserContext.new_page
browser_close=Browser.close;context_close=BrowserContext.close;page_close=Page.close;page_goto=Page.goto;page_reload=Page.reload
def new_browser_page(self,*a,**kw):return attach(browser_new(self,*a,**kw))
def new_context_page(self,*a,**kw):return attach(context_new(self,*a,**kw))
def close_browser(self,*a,**kw):
    close_pages(lambda p:p.context.browser==self);return browser_close(self,*a,**kw)
def close_context(self,*a,**kw):
    close_pages(lambda p:p.context==self);return context_close(self,*a,**kw)
def close_page(self,*a,**kw):
    close_pages(lambda p:p==self);return page_close(self,*a,**kw)
def goto(self,*a,**kw):
    flush(self);return page_goto(self,*a,**kw)
def reload(self,*a,**kw):
    flush(self);return page_reload(self,*a,**kw)
Browser.new_page=new_browser_page;BrowserContext.new_page=new_context_page
Browser.close=close_browser;BrowserContext.close=close_context;Page.close=close_page;Page.goto=goto;Page.reload=reload
# Flush before the public sync_playwright context stops its transport.
manager=type(sync_playwright());manager_exit=manager.__exit__
def exit_manager(self,*a,**kw):
    close_pages(lambda p:True);return manager_exit(self,*a,**kw)
manager.__exit__=exit_manager
try:
    runpy.run_path(str(test),run_name='__main__')
finally:
    close_pages(lambda p:True)
    # Store only compact exact-source snapshots. A missing capture is explicit,
    # never silently treated as a successful coverage run.
    output.write_text(json.dumps({'snapshots':snapshots,'errors':errors,'test':test.name}))
if errors or not snapshots:
    print('Browser coverage incomplete:',errors or 'no mapped application scripts',flush=True)
    sys.exit(1)
print('PASS browser coverage collected',len(snapshots),flush=True)
