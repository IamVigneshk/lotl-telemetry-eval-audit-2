import unittest,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
class CoreTests(unittest.TestCase):
    def test_payload_uses_unit_fields_not_identifiers(self):
        import optc_core as c
        e={'object':'PROCESS','action':'CREATE','hostname':'secret','pid':7,'properties':{'command_line':'cmd /c whoami','image_path':'cmd.exe','parent_image_path':'explorer.exe','user':'secret'}}
        self.assertEqual(c.payload(e),'cmd /c whoami\ncmd.exe\nexplorer.exe')
        e.update(object='SHELL',action='COMMAND');e['properties']['payload']='whoami'
        self.assertEqual(c.payload(e),'whoami\ncmd.exe')
    def test_attributed_hosts_stay_with_campaign(self):
        import optc_core as c
        self.assertEqual(c.host_partition('SysClient0201.systemia.com',{'sysclient0201':'sc1'}),'sc1')
        self.assertEqual(c.host_partition('SYSCLIENT0999.systemia.com',{}),c.host_partition('sysclient0999',{}))
    def test_reservoir_is_order_invariant(self):
        import optc_core as c
        a=c.PrioritySample(3);b=c.PrioritySample(3)
        for i in range(20):a.add(str(i),{'id':i})
        for i in reversed(range(20)):b.add(str(i),{'id':i})
        self.assertEqual(a.rows(),b.rows());self.assertEqual(len(a.rows()),3)
if __name__=='__main__':unittest.main()
