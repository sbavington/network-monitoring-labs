import unittest
from lab_model import inspect, affinity, capacity, FILES
class Models(unittest.TestCase):
    def test_captures(self):
        for n,count in enumerate([10,9,6,10,10,11,4],1):
            c=inspect(n); self.assertEqual(c['summary']['records'],count);self.assertEqual(c['file'],FILES[n])
        full=inspect(1)['records'];self.assertIn('GET /status',full[3]['text']);self.assertIn('200 OK',full[5]['text'])
        self.assertEqual(full[0]['fields']['ip_header_offset'],14)
        self.assertEqual(inspect(5)['records'][0]['fields']['ip_header_offset'],18)
        self.assertEqual(inspect(4)['summary']['truncated'],10)
        self.assertEqual(inspect(4)['records'][3]['fields']['payload_captured'],0)
        dup=inspect(6)['records'];self.assertEqual(dup[3]['hex'],dup[4]['hex']);self.assertEqual(dup[4]['time_us']-dup[3]['time_us'],100)
        dns=inspect(7)['records'];self.assertEqual(dns[0]['fields']['ethernet_destination'],'ff:ff:ff:ff:ff:ff')
        self.assertEqual(dns[2]['fields']['dns_question'],'demo.test');self.assertEqual(dns[3]['fields']['dns_answer'],'192.0.2.20')
    def test_affinity(self):
        for n in range(2,5):
            x=affinity(n,True);self.assertEqual(x['unique_flows'],6)
            self.assertTrue(all(r['sensor']==r['reverse'] for r in x['flows']))
            self.assertEqual(sum(r['mbps'] for r in x['loads']),1200)
        self.assertEqual(affinity(2,False)['unique_flows'],5)
    def test_capacity(self):
        x=capacity();self.assertAlmostEqual(x['mpps'],37.20238,places=4)
        self.assertAlmostEqual(x['both_mpps'],74.40476,places=4);self.assertEqual(x['buffer_mb'],45)
        self.assertEqual(x['nplus1_tools'],4);self.assertTrue(x['nplus1_ok'])
        self.assertEqual(x['stage_loss'],{'mirror':12000,'broker':5000,'sensor':0})
        self.assertEqual(x['loss_percent'],17)
        with self.assertRaises(ValueError):capacity(source=10,mirror=20)
if __name__=='__main__':unittest.main()
