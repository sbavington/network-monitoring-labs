"""Optional end-to-end browser test. Needs Playwright and Chromium on the test host."""
import json, os
from playwright.sync_api import sync_playwright
BASE=os.getenv('LAB_BASE','http://127.0.0.1:8085')
with sync_playwright() as p:
    browser=p.chromium.launch(executable_path=os.getenv('CHROMIUM','/usr/bin/chromium'),args=['--no-sandbox'])
    page=browser.new_page(viewport={'width':1280,'height':900})
    errors=[]
    page.on('pageerror',lambda error:errors.append(str(error)))
    page.goto(BASE);page.locator('#packetRows tr').first.wait_for()
    assert page.locator('#packetRows tr').count()==10
    page.locator('#packetRows tr').nth(3).click()
    assert 'GET /status' in page.locator('#packetDetail').inner_text()
    page.screenshot(path='/tmp/nm-lab1.png',full_page=True)
    for n,count in [(2,9),(3,6),(4,10),(5,10),(6,11),(7,4)]:
        page.locator(f'nav button[data-id="{n}"]').click()
        page.locator('#packetRows tr').first.wait_for()
        assert page.locator('#packetRows tr').count()==count
    page.locator('nav button[data-id="8"]').click()
    page.locator('#aff .stat').first.wait_for()
    assert '6' in page.locator('#aff .stat').nth(1).inner_text()
    page.locator('#context').uncheck()
    page.wait_for_function("document.querySelectorAll('#aff .stat')[1].innerText.includes('5')")
    page.locator('#pool').select_option('4')
    page.wait_for_function("document.querySelectorAll('#aff .stat')[2].innerText.includes('4')")
    page.screenshot(path='/tmp/nm-lab8.png',full_page=True)
    page.locator('nav button[data-id="9"]').click()
    page.locator('#cap .stat').first.wait_for()
    assert '37.202' in page.locator('#cap .stat').first.inner_text()
    assert '45 MB' in page.locator('#cap .stat').nth(2).inner_text()
    page.locator('input[name="source"]').fill('80000');page.locator('button[type="submit"]').click()
    page.locator('#cap .error').wait_for()
    page.locator('button[type="reset"]').click()
    page.locator('#cap .stat').first.wait_for()
    page.screenshot(path='/tmp/nm-lab9.png',full_page=True)
    page.locator('nav button[data-id="10"]').click()
    assert '15 Gbps peak packet copies' in page.locator('#designResult').inner_text()
    page.locator('.method').nth(4).select_option('Flow telemetry only')
    assert 'Flow export: Virtual east-west' in page.locator('#feeds').inner_text()
    assert '11 Gbps peak packet copies' in page.locator('#designResult').inner_text()
    page.locator('#ndrCap').fill('1')
    assert 'insufficient' in page.locator('#designResult').inner_text()
    page.locator('#ndrCap').fill('25')
    page.locator('.method').nth(4).select_option('Virtual mirror')
    for id in ['contextTest','blind','lossTest','fail','bypass']:page.locator('#'+id).fill('Fictional acceptance exercise: '+id)
    with page.expect_download() as d:page.locator('#exportDesign').click()
    path=d.value.path()
    assert json.load(open(path))['self_review_complete']
    page.screenshot(path='/tmp/nm-lab10.png',full_page=True)
    page.locator('#complete').click()
    assert '1 / 10 complete' in page.locator('#progress').inner_text()
    assert not errors,errors
    # Check the mobile viewport doesn't overflow the document.
    page.set_viewport_size({'width':390,'height':844})
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    print('PASS all 10 lab browser workflows, packet content, affinity, capacity, validation, worksheet download, progress and mobile width')
    browser.close()
