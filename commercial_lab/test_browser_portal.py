"""Native Chromium browser qualification, using only synthetic local customers.

Requires the CI runner's installed Chrome and matching chromedriver. Never
uses real credentials, external identity providers or Stripe. Browser and
driver are disposed after the tests; no screenshots or secrets are retained.
"""
import http.client
import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from commercial_lab.test_customer_portal import PortalTests

class BrowserTests(PortalTests):
    def setUp(self):
        super().setUp()
        chrome=shutil.which("google-chrome") or shutil.which("chromium")
        driver=shutil.which("chromedriver")
        if not chrome or not driver:raise RuntimeError("native browser and matching driver required")
        with socket.socket() as s:
            s.bind(("127.0.0.1",0))
            self.driver_port=s.getsockname()[1]
        self.proc=subprocess.Popen([driver,"--port="+str(self.driver_port)],
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.addCleanup(self.stop_driver)
        self.session=None
        self.wait(lambda:self.driver_ready())
        profile=tempfile.TemporaryDirectory()
        self.addCleanup(profile.cleanup)
        response=self.command("POST","/session",{"capabilities":{"alwaysMatch":{
            "browserName":"chrome","goog:chromeOptions":{"binary":chrome,"args":[
                "--headless=new","--no-sandbox","--disable-dev-shm-usage",
                "--disable-background-networking","--disable-component-update",
                "--disable-sync","--no-first-run","--no-default-browser-check",
                "--no-proxy-server","--window-size=1000,900",
                "--user-data-dir="+profile.name]}}}})
        self.session=response["sessionId"]
        self.addCleanup(self.close_browser)
        self.browser("POST","/url",{"url":"http://127.0.0.1:"+str(self.server.server_port)+"/"})
    def wait(self,predicate):
        deadline=time.monotonic()+10
        while time.monotonic()<deadline:
            if predicate():return
            time.sleep(.05)
        self.fail("browser condition not reached")
    def command(self,method,path,data=None):
        conn=http.client.HTTPConnection("127.0.0.1",self.driver_port,timeout=15)
        try:
            conn.request(method,path,body=None if data is None else json.dumps(data),
                         headers={"Content-Type":"application/json"})
            response=conn.getresponse()
            value=json.loads(response.read())["value"]
            if response.status!=200:raise RuntimeError("WebDriver command refused")
            return value
        finally:conn.close()
    def driver_ready(self):
        if self.proc.poll() is not None:raise RuntimeError("browser driver stopped")
        try:return self.command("GET","/status")["ready"]
        except (OSError,http.client.HTTPException):return False
    def browser(self,method,path,data=None):
        return self.command(method,"/session/"+self.session+path,data)
    def close_browser(self):
        if self.session is not None:self.browser("DELETE","")
    def stop_driver(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill();self.proc.wait(5)
    def element(self,name):
        result=self.browser("POST","/element",{"using":"css selector","value":"#"+name})
        return "/element/"+result["element-6066-11e4-a52e-4f735466cecf"]
    def fill(self,name,text):
        element=self.element(name)
        self.browser("POST",element+"/clear",{})
        self.browser("POST",element+"/value",{"text":text})
    def click(self,name):
        self.browser("POST",self.element(name)+"/click",{})
    def read(self,name,prop="textContent"):
        return self.browser("POST","/execute/sync",{"script":
            "return document.getElementById(arguments[0])[arguments[1]];",
            "args":[name,prop]})
    def wait_request(self):
        self.wait(lambda:not self.read("report","disabled"))
    def test_browser_paid_tiers_and_identity_change(self):
        self.fill("session",self.a)
        self.click("report")
        self.wait_request()
        self.assertIn("Inventory observations: 10",self.read("result"))
        self.click("fleet")
        self.wait_request()
        self.assertEqual(self.read("result"),"")
        self.assertIn("refus",self.read("status"))
        self.fill("session",self.b)
        self.click("report")
        self.wait_request()
        self.assertIn("Inventory observations: 10",self.read("result"))
        self.fill("session",self.a)
        self.assertEqual(self.read("result"),"")
        self.fill("session",self.b)
        self.click("fleet")
        self.wait_request()
        self.assertEqual(json.loads(self.read("result"))["fresh_machines"],1)
        self.fill("owners","owner_a")
        self.click("portfolio")
        self.wait_request()
        self.assertEqual(json.loads(self.read("result"))["organizations"],1)
        self.click("logout")
        self.wait_request()
        self.assertEqual(self.read("session","value"),"")
        self.assertEqual(self.read("owners","value"),"")
        self.fill("session",self.b)
        self.click("report")
        self.wait_request()
        self.assertEqual(self.read("result"),"")
        self.assertIn("refus",self.read("status"))
        self.assertEqual(self.browser("POST","/execute/sync",{"script":
            "return [localStorage.length,sessionStorage.length,document.cookie];","args":[]}),[0,0,""])
        self.assertNotIn(self.a,self.browser("GET","/url"))
        self.assertNotIn(self.b,self.browser("GET","/url"))

for _name in dir(PortalTests):
    if _name.startswith("test_"):setattr(BrowserTests,_name,None)
del PortalTests

if __name__=="__main__":unittest.main()
