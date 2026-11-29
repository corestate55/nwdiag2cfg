"""設計原則と拠点間比較（ナレッジ v1.2.1 6.6、L-07、X-04）のテスト。合成図 tests/fixtures/two_sites.drawio を使う。"""
import csv
import os
import tempfile
import unittest

from .test_lab import run, block

HERE = os.path.dirname(os.path.abspath(__file__))
TWO = os.path.join(HERE, 'fixtures', 'two_sites.drawio')


def read(out, name):
    with open(os.path.join(out, name), encoding='utf-8') as f:
        return f.read()


def rows(out):
    with open(os.path.join(out, 'review.csv'), encoding='utf-8-sig', newline='') as f:
        return list(csv.DictReader(f))


class DesignTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.out = os.path.join(cls.tmp.name, 'v12')
        cls.rc, _, cls.err = run('-f', TWO, '-t', '物理・論理', '-o', cls.out, '-q')

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_complement_uses_own_vlan(self):
        """bb1 のコア間に EXT を補う。値は bb1 の VLAN102（aa1 の VLAN2 は写さない。6.3）"""
        self.assertEqual(self.rc, 0, self.err)
        for n in ('bb1-core01', 'bb1-core02'):
            b = block(read(self.out, 'configs/%s.cfg' % n), 'interface TenGigabitEthernet0/24')
            self.assertIn('switchport trunk allowed vlan 102,110 ! WARN', b)
            self.assertIn('図の描き漏れを補完: EXT（VLAN102）', b)

    def test_no_change_on_other_site(self):
        b = block(read(self.out, 'configs/aa1-core01.cfg'), 'interface TenGigabitEthernet0/24')
        self.assertIn('switchport access vlan 2\n', b)
        self.assertNotIn('補完', b)

    def test_one_row_for_l07_and_x04(self):
        """同じ事象の L-07 と X-04 は1行（v1.2.1 8.2）"""
        rs = [r for r in rows(self.out) if 'bb1-core01 ⇔ bb1-core02 EXT' in r['対象']]
        self.assertEqual(len(rs), 1, rs)
        self.assertEqual((rs[0]['チェックID'], rs[0]['重要度']), ('L-07 / X-04', 'ERROR'))
        md = read(self.out, 'review.md')
        self.assertRegex(md, r'\| L-07 \| [^|]+\| 該当あり（R-001')
        self.assertRegex(md, r'\| X-04 \| [^|]+\| 該当あり（R-001')

    def test_three_judgements(self):
        cm = read(self.out, 'configs.md')
        self.assertRegex(cm, r'\| コア間 \| EXT \| aa1 \| bb1 \| 描き漏れ \|')
        self.assertRegex(cm, r'\| コア間 \| DATA \| bb1 \| aa1 \| 意図した差 \|')
        self.assertRegex(cm, r'\| コア⇔L2SW \| VOICE \| aa1 \| bb1 \| 判断できない差 \|')
        x04 = [r for r in rows(self.out) if r['チェックID'] == 'X-04']
        self.assertEqual([(r['重要度'], r['対象']) for r in x04], [('INFO', 'コア⇔L2SW VOICE（bb1）')])

    def test_diff_and_guess_listed(self):
        cm = read(self.out, 'configs.md')
        sec7 = cm[cm.index('## 7.'):cm.index('## 8.')]
        self.assertIn('EXT（VLAN102）を追加', sec7)
        self.assertIn('【推測：拠点比較】', cm)

    def test_v11_compatible(self):
        """sites_aligned = false、l2_switching = "any" なら補完しない（v1.1 と同じ判定）"""
        proj = os.path.join(self.tmp.name, 'v11.toml')
        with open(proj, 'w', encoding='utf-8') as f:
            f.write('[defaults]\nsites_aligned = false\nl2_switching = "any"\n')
        out = os.path.join(self.tmp.name, 'v11')
        rc, _, err = run('-f', TWO, '-t', '物理・論理', '-o', out, '-p', proj, '-q')
        self.assertEqual(rc, 0, err)
        b = block(read(out, 'configs/bb1-core01.cfg'), 'interface TenGigabitEthernet0/24')
        self.assertIn('switchport access vlan 110\n', b)
        self.assertNotIn('102', b)
        rs = [r for r in rows(out) if 'bb1-core01 ⇔ bb1-core02 EXT' in r['対象']]
        self.assertEqual([(r['チェックID'], r['重要度']) for r in rs], [('L-07', 'WARN')])
        self.assertIn('対象外（既定値ファイルで sites_aligned = false）', read(out, 'review.md'))


if __name__ == '__main__':
    unittest.main()
