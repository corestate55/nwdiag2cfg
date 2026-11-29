"""設計原則と拠点間比較による描き漏れの判断（ナレッジ v1.2.1 6.6、L-07、X-04）。

コンフィグを作る前に動かす。

1. 冗長ペア（VIP のある SVI）ごとに、ペアの2台の間の L2 経路を調べる（G-1、G-2）。
   l2_switching = "core" のときは FW・ルーターを通る経路を数えない。コア配下の L2SW を通る経路は認める。
2. 拠点ごとに、L3 機器どうしのリンクを「機能の組」（コア間、コア⇔FW、コア⇔RT、コア⇔L2SW）に分け、
   通しているセグメントを名前で比べる（G-3）。差を「意図した差／描き漏れ／判断できない差」に分ける。
3. ペア間の L2 経路が FW・RT 経由だけ（または無い）セグメントは、図の描き漏れとしてペアの直結リンク（Po）に
   所属を補う。他拠点の同じ構成があれば根拠に添え、指摘は `L-07 / X-04` の1行にまとめる（v1.2.1 8.2）。
"""
import re
from collections import defaultdict

from .build import seg_ident, norm_name
from .checks import l2_edges, components
from .model import Membership

L3_ROLES = ('l3sw',)
NO_L2 = ('fw', 'router')
CLASS_ORDER = ['コア間', 'コア⇔FW', 'コア⇔RT', 'コア⇔L2SW']
JP_WORD = re.compile(r'[ぁ-んァ-ヶ一-龥ー]{2,}')


def _cls(da, db):
    roles = {da.role, db.role}
    if da.role == 'l3sw' and db.role == 'l3sw':
        return 'コア間' if da.pair is db else None
    if 'l3sw' not in roles:
        return None
    other = (roles - {'l3sw'}).pop()
    return {'fw': 'コア⇔FW', 'router': 'コア⇔RT', 'l2sw': 'コア⇔L2SW'}.get(other)


def _pairs(M):
    out = []
    for a in sorted(M.nw(), key=lambda d: d.cfgname):
        b = a.pair
        if b is None or not a.primary or a.role != 'l3sw' or b.role != 'l3sw':
            continue
        out.append((a, b))
    return out


def _vip_segs(a, b):
    ks = []
    keys_b = {x.segkey for x in b.l3 if x.kind == 'svi'}
    for l3 in a.l3:
        if l3.kind == 'svi' and l3.vip is not None and l3.segkey in keys_b and l3.segkey not in ks:
            ks.append(l3.segkey)
    return ks


def pair_status(M, a, b, key, edges, core_only):
    """direct / l2sw / fwrt / none"""
    es = edges.get(seg_ident(M, key), [])
    if any({x[0].uid, x[1].uid} == {a.uid, b.uid} for x in es):
        return 'direct'

    def conn(skip):
        e2 = [(x[0].uid, x[1].uid) for x in es if not (skip and (x[0].role in NO_L2 or x[1].role in NO_L2))]
        nodes = {u for e in e2 for u in e} | {a.uid, b.uid}
        f = components(nodes, e2)
        return f(a.uid) == f(b.uid)
    if conn(True):
        return 'l2sw'
    if conn(False):
        return 'fwrt' if core_only else 'l2sw'
    return 'none'


def _site_label(M, site):
    inv = {v: k for k, v in M.site_names.items()}
    return '%s（%s）' % (inv[site], site) if site in inv else site


def _aliases(M, name):
    """セグメントの別名（補助ページのラベルの日本語の語。例: MGMT → 管理）"""
    words = {name}
    if M.aux is not None:
        for a in M.aux.segments:
            if norm_name(a['name']) == norm_name(name):
                words.update(w for w in JP_WORD.findall(a.get('text', '')) if w not in ('拠点',))
    return words


def _notes(M):
    out = [(it.text, it.id) for it in M.raw.notes]
    if M.aux is not None:
        out += [(n['text'], n['id']) for n in M.aux.notes]
        out += [(t, None) for t in M.aux.texts if len(t) >= 12 and JP_WORD.search(t)]
    return out


def _note_for(M, sites, name):
    inv = {v: k for k, v in M.site_names.items()}
    snames = [inv[s] for s in sites if s in inv]
    words = _aliases(M, name)
    for text, cid in _notes(M):
        if snames and not any(s in text for s in snames):
            continue
        if any(w in text for w in words):
            return text, cid
    return None


def run(M):
    F = M.F
    P = M.project
    core_only = P.get('l2_switching') == 'core'
    aligned = bool(P.get('sites_aligned'))
    M.design = dict(pairs=[], compare=[], complements=[])
    edges = l2_edges(M)

    # ---- 1. ペア間の L2 経路
    status = {}
    for a, b in _pairs(M):
        for k in _vip_segs(a, b):
            st = pair_status(M, a, b, k, edges, core_only)
            status[(a.uid, k)] = st
            M.design['pairs'].append(dict(a=a, b=b, key=k, status=st))
    P.note_default('l2_switching', [a.cfgname for a, b in _pairs(M)])

    # ---- 2. 拠点間比較（X-04）
    sites = sorted({d.site for d in M.nw() if d.site})
    carried = defaultdict(lambda: defaultdict(set))   # class -> site -> {name}
    for k, es in edges.items():
        sg = M.segments.get(k)
        if sg is None or not sg.vlan:
            continue
        for da, db, ua, ub, lk in es:
            c = _cls(da, db)
            if c and da.site == db.site:
                carried[c][da.site].add(sg.name)
    seg_names = defaultdict(set)
    present = defaultdict(set)   # site -> 機器のどこかのポートに出ているセグメント名
    for sg in M.segments.values():
        if sg.vlan:
            seg_names[sg.site].add(sg.name)
    for d in M.nw():
        for pt in d.ports.values():
            for k in pt.eff_memb():
                if k in M.segments:
                    present[d.site].add(M.segments[k].name)
    omission = {}   # (site, name) -> dict
    if not aligned:
        F.not_applicable('X-04', '既定値ファイルで sites_aligned = false')
    elif len(sites) < 2:
        F.not_applicable('X-04', '拠点が1つ（%s）' % (sites[0] if sites else '-'))
    else:
        P.note_default('sites_aligned', [d.cfgname for d in M.nw()])
        for c in CLASS_ORDER:
            ss = [s for s in sites if carried[c].get(s)]
            if len(ss) < 2:
                continue
            names = sorted(set().union(*(carried[c][s] for s in ss)))
            for n in names:
                have = [s for s in ss if n in carried[c][s]]
                lack = [s for s in ss if n not in carried[c][s] and n in seg_names[s]]
                if not lack or not have:
                    continue
                for s in lack:
                    row = dict(cls=c, name=n, lack=s, have=have, judge='', reason='', note=None)
                    note = _note_for(M, [s] + have, n)
                    pair = next(((a, b) for a, b in _pairs(M) if a.site == s), None)
                    key = next((k for k in M.segments if k[0] == s and M.segments[k].name == n), None)
                    st = status.get((pair[0].uid, key)) if (pair and key) else None
                    if c == 'コア間' and st in ('fwrt', 'none'):
                        row['judge'] = '描き漏れ'
                        row['reason'] = '%s の %s は冗長ペアを組むが、ペア間の L2 経路が%s（G-1、G-2）。%s のコア間は %s を通す' % (
                            _site_label(M, s), n, 'FW・RT 経由だけ' if st == 'fwrt' else '無い',
                            '・'.join(_site_label(M, h) for h in have), n)
                        omission[(s, n)] = row
                    elif c == 'コア間' and st == 'l2sw':
                        row['judge'] = '意図した差'
                        row['reason'] = '%s の %s はコア配下の L2SW 経由でペアがつながる（G-2 を満たす）' % (s, n)
                    elif note is not None:
                        row['judge'] = '意図した差'
                        row['reason'] = '注記で説明されている'
                    elif n in present[s]:
                        row['judge'] = '意図した差'
                        row['reason'] = '%s では %s を別の形で収容している（機器の有無・規模による拠点差）' % (s, n)
                    else:
                        row['judge'] = '判断できない差'
                        row['reason'] = '差を説明する注記も、設計原則に反する点も見当たらない'
                    if note is not None:
                        row['note'] = note
                    M.design['compare'].append(row)
                    if row['judge'] == '判断できない差':
                        F.add('X-04', 'INFO', '%s %s（%s）' % (c, n, s),
                              '%s の%sに %s が無い（%s にはある）' % (s, c, n, '・'.join(have)),
                              basis='拠点間で同じ役割のリンクの所属を比較（6.6 G-3）',
                              recommend='意図した差か描き漏れかを確認する', provisional='図のとおり設定')
        F.ran('X-04')

    # ---- 3. 補完（L-07、必要なら X-04 と1行）
    for item in M.design['pairs']:
        a, b, k, st = item['a'], item['b'], item['key'], item['status']
        if st not in ('fwrt', 'none') or not core_only:
            continue
        sg = M.segments[k]
        units = []
        for lk in M.links:
            if lk.b is None or {lk.a.dev.uid, lk.b.dev.uid} != {a.uid, b.uid}:
                continue
            for p in (lk.a, lk.b):
                u = p.po if p.po is not None else p
                if u not in units:
                    units.append(u)
        om = omission.get((a.site, sg.name))
        checks = 'L-07 / X-04' if om else 'L-07'
        via = 'FW・RT 経由だけ' if st == 'fwrt' else '無い'
        other = ('。%s のコア間は %s を通す（G-3）' % ('・'.join(_site_label(M, h) for h in om['have']), sg.name)) if om else ''
        target = '%s ⇔ %s %s' % (a.cfgname, b.cfgname, sg.name)
        if not units:
            F.add(checks, 'ERROR', target, 'VRRP を組む VLAN%s のペア間の L2 経路が%s。ペアの直結リンクも無い' % (sg.vlan_text(), via),
                  basis='図の所属から VLAN ごとのグラフを作って確認（6.6 G-1、G-2）%s' % other,
                  recommend='コア間のリンクを描き、このセグメントの所属線を足す',
                  provisional='補完できない（直結リンクなし）。図のとおり設定').attach(a.cfgname).attach(b.cfgname)
            item['flagged'] = True
            continue
        names = '・'.join('%s %s' % (u.dev.cfgname, u.name) for u in units)
        comment = '図の描き漏れを補完: %s（VLAN%s）。ペア間の L2 経路が%s（G-1、G-2）%s' % (
            sg.name, sg.vlan_text(), via, ('。%sと同じ構成' % '・'.join(_site_label(M, h) for h in om['have'])) if om else '')
        f = F.add(checks, 'ERROR', target,
                  '冗長ペアを組む %s（VLAN%s）が、ペアの直結リンク（%s）に描かれていない。ペア間の L2 経路が%s' % (
                      sg.name, sg.vlan_text(), names, via),
                  basis='図の所属から VLAN ごとのグラフを作って確認。FW・RT は L2 経路に数えない（6.6 G-1、G-2）%s' % other,
                  recommend='図の %s に %s の所属線を追加する' % (names, sg.name),
                  provisional='描き漏れとして %s に VLAN%s を補完（6.6、【推測：拠点比較】）' % (names, sg.vlan_text()))
        f.comment = comment
        reason = '冗長ペアの %s はペア間に L2 経路を持つ（G-2）。FW・RT 経由だけでは成り立たない（G-1）%s' % (sg.name, other)
        for u in units:
            before = '、'.join(M.segments[x].name for x in u.memb if x in M.segments) or '-'
            u.memb[k] = Membership(k, 'design', note=reason)
            f.attach(u.dev.cfgname, u.name)
            for m in u.members:
                f.attach(u.dev.cfgname, m.name)
            M.diffs.append(dict(dev=u.dev.cfgname, port=u.name, diagram=before, cfg='%s（VLAN%s）を追加' % (sg.name, sg.vlan_text()),
                                why='%s 図の描き漏れを補完（6.6）' % checks, fid=None))
            M.guess(u.dev.cfgname, '%s の所属' % u.name, '+ %s（VLAN%s）' % (sg.name, sg.vlan_text()),
                    '描き漏れの補完【推測：拠点比較】。' + reason, who='設計者（図の修正）')
        item['flagged'] = True
        item['complemented'] = [(u.dev.uid, u.name) for u in units]
        M.design['complements'].append(dict(target=target, units=names, seg=sg.name, finding=f))
    F.ran('L-07')
    return M
