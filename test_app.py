import os,tempfile,unittest
folder=tempfile.TemporaryDirectory(); os.environ['DATABASE_PATH']=folder.name+'/test.db'; os.environ['ADMIN_PASSWORD']='test-admin-only-123'; os.environ['COOKIE_SECURE']='0'; os.environ['RENDER']='false'
from app import app
class SecurityTests(unittest.TestCase):
    def test_flow(self):
        c=app.test_client(); h={'X-CloudShield':'1'}
        def post(path, data): return c.post('/api/'+path,json=data,headers=h)
        self.assertEqual(c.get('/api/audit').status_code,401)
        self.assertEqual(c.post('/api/register',json={}).status_code,403)
        user={'username':'testuser','password':'test-user-only-123'}
        self.assertEqual(post('register',user).status_code,201)
        r=post('login',user); self.assertEqual(r.status_code,200); self.assertIn('HttpOnly',r.headers['Set-Cookie'])
        self.assertEqual(c.get('/api/audit').status_code,403)
        self.assertEqual(post('logout',{}).status_code,200)
        self.assertEqual(c.get('/api/me').status_code,401)
        self.assertEqual(post('login',{'username':'admin','password':'test-admin-only-123'}).status_code,200)
        self.assertEqual(c.get('/api/audit').status_code,200)
        for _ in range(5): self.assertEqual(post('login',{'username':'baduser','password':'wrong'}).status_code,401)
        self.assertEqual(post('login',{'username':'baduser','password':'wrong'}).status_code,429)
        self.assertIn('Content-Security-Policy',c.get('/').headers)
