"""実際の図（書籍・セミナー資料）での回帰テスト。ファイルが無い環境ではスキップする。

ファイルの場所は環境変数で変えられる:
  NWDIAG2CFG_BOOK=.../diagrams.drawio.svg
  NWDIAG2CFG_SEMINAR=.../演習作例_実践編2.drawio.svg
"""
import os
import re
import tempfile
import unittest

from .test_lab import run, block

BOOK = os.environ.get('NWDIAG2CFG_BOOK', '/mnt/project-files/nwdiagbook/diagrams.drawio.svg')
SEMINAR = os.environ.get('NWDIAG2CFG_SEMINAR', '/mnt/project-files/additional_diagrams/演習作例_実践編2.drawio.svg')


def read(out, name):
    with open(os.path.join(out, 'configs', name + '.cfg'), encoding='utf-8') as f:
        return f.read()


@unittest.skipUnless(os.path.exists(BOOK), 'diagrams.drawio.svg が無い')
class Book4CTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.out = os.path.join(cls.tmp.name, 'o')
        cls.rc, _, cls.err = run('-f', BOOK, '-t', '物理・論理合成図_4C', '--aux-tab', '論理構成図_4C', '-o', cls.out, '-q')

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_devices(self):
        self.assertEqual(self.rc, 0, self.err)
        self.assertEqual(len(os.listdir(os.path.join(self.out, 'configs'))), 18)

    def test_os1_po1(self):
        """大阪 Po1 の EXT（VLAN2）は図の描き漏れ。FW・RT 経由でしか VRRP がつながらないので補完する（ナレッジ v1.2.1 6.6）"""
        c = read(self.out, 'os1-core01')
        for ifn in ('interface Port-channel1', 'interface TenGigabitEthernet0/23', 'interface TenGigabitEthernet0/24'):
            b = block(c, ifn)
            self.assertIn('switchport trunk allowed vlan 2,9-11,300-399 ! WARN', b, ifn)
            self.assertIn('図の描き漏れを補完: EXT（VLAN2）', b, ifn)

    def test_design_findings(self):
        with open(os.path.join(self.out, 'review.md'), encoding='utf-8') as f:
            md = f.read()
        self.assertRegex(md, r'\| ERROR \| L-07 / X-04 \| [^|]+\| os1-core01 ⇔ os1-core02 EXT \|')
        self.assertNotIn('tk1-core01 ⇔ tk1-core02 MGMT', md)   # L2SW 経由は G-2 で可
        with open(os.path.join(self.out, 'configs.md'), encoding='utf-8') as f:
            cm = f.read()
        self.assertRegex(cm, r'\| コア間 \| MGMT \| os1 \| tk1 \| 意図した差 \|')

    def test_floor_trunk_full_range(self):
        """フロアSW 向けの trunk は払い出し単位があっても範囲全体（ナレッジ v1.3 5.4、6.6 G-4）"""
        b = block(read(self.out, 'tk1-core01'), 'interface TenGigabitEthernet0/7')
        self.assertRegex(b, r'switchport trunk allowed vlan 9,300-399\b')
        self.assertNotIn('<TBD', b)
        f = read(self.out, 'tk1-fnacc01')
        for ifn in ('interface Port-channel1', 'interface TenGigabitEthernet0/1'):
            self.assertRegex(block(f, ifn), r'switchport trunk allowed vlan 9,300-399\b', ifn)
        self.assertIn('vlan 300-399', f)

    def test_floor_access_tbd(self):
        """1 VLAN しか書けない access ポートだけ、単位ごとの <TBD>（5.4）"""
        f = read(self.out, 'tk1-fnacc01')
        self.assertIn('switchport access vlan <TBD:OFFICE_Fn_VLAN@tk1-fnacc01>', f)

    def test_no_unit_note_finding(self):
        """払い出し単位の注記が無いことは指摘しない（5.4）"""
        with open(os.path.join(self.out, 'review.md'), encoding='utf-8') as f:
            md = f.read()
        self.assertNotIn('払い出し単位（注記）が見つからない', md)
        with open(os.path.join(self.out, 'configs.md'), encoding='utf-8') as f:
            self.assertRegex(f.read(), r'\| aggregate_trunk \| full \|')

    def test_aggregate_trunk_unit(self):
        """aggregate_trunk = "unit" なら 0.2.0 までと同じく、フロアSW 向けの trunk も <TBD>"""
        with tempfile.TemporaryDirectory() as d:
            toml = os.path.join(d, 'p.toml')
            with open(toml, 'w', encoding='utf-8') as f:
                f.write('[defaults]\naggregate_trunk = "unit"\n')
            out = os.path.join(d, 'o')
            rc, _, err = run('-f', BOOK, '-t', '物理・論理合成図_4C', '--aux-tab', '論理構成図_4C', '-p', toml, '-o', out, '-q')
            self.assertEqual(rc, 0, err)
            b = block(read(out, 'tk1-core01'), 'interface TenGigabitEthernet0/7')
            self.assertIn('switchport trunk allowed vlan 9,<TBD:OFFICE_Fn_VLAN@tk1-fnacc01>', b)
            # 複数の単位を通すコア間 Po1 は範囲のまま
            self.assertIn('switchport trunk allowed vlan 2,10-11,100-399', block(read(out, 'tk1-core01'), 'interface Port-channel1'))

    def test_mgmt_from_logical_page(self):
        b = block(read(self.out, 'os1-core01'), 'interface Vlan9')
        self.assertIn('ip address 172.18.1.1 255.255.255.0', b)

    def test_routes(self):
        c = read(self.out, 'os1-core01')
        self.assertIn('ip route 0.0.0.0 0.0.0.0 172.18.0.1', c)
        self.assertIn('ip route 172.17.0.0 255.255.0.0 172.18.0.2', c)

    def test_known_findings(self):
        with open(os.path.join(self.out, 'review.md'), encoding='utf-8') as f:
            md = f.read()
        self.assertRegex(md, r'A-01 \| [^|]+\| os1 MGMT ⇔ tk1 DMZ')
        self.assertIn('os1-core02 Gi0/1', md)          # Te0/5 の誤記（P-03）
        self.assertRegex(md, r'N-01 \| [^|]+\| tk1-fnacc01 ')


@unittest.skipUnless(os.path.exists(SEMINAR), '演習作例_実践編2.drawio.svg が無い')
class SeminarTest(unittest.TestCase):
    def test_nagoya(self):
        with tempfile.TemporaryDirectory() as d:
            for tab in ('物理・論理', '物理・論理(発展)'):
                out = os.path.join(d, re.sub(r'\W', '_', tab))
                rc, _, err = run('-f', SEMINAR, '-t', tab, '-o', out, '-q')
                self.assertEqual(rc, 0, err)
                fw = read(out, 'ngt1-fw01')
                self.assertIn('nameif outside', fw)
                self.assertIn('tunnel source interface outside', fw)
                core = read(out, 'ngt1-core01')
                self.assertIn('vrf definition N-corp', core)
                self.assertIn('interface Vlan90', core)
                with open(os.path.join(out, 'configs.md'), encoding='utf-8') as f:
                    self.assertIn('対象外（拠点が1つ（ngt1））', f.read())


if __name__ == '__main__':
    unittest.main()
