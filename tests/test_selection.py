import hashlib, json, os, sqlite3, sys, tempfile, time, unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'control' / 'node'))
import bindings  # noqa: E402
import policy  # noqa: E402

NOW = 1_800_000_000.0
TOKEN = 'a' * 64


def make_db(path, rows):
    db = sqlite3.connect(path)
    db.execute('PRAGMA journal_mode=WAL')
    db.execute('CREATE TABLE nodes(id TEXT PRIMARY KEY, name TEXT, ip TEXT, capacity REAL, weight INTEGER NOT NULL DEFAULT 1, state TEXT, token_hash TEXT, created REAL)')
    db.executemany('INSERT INTO nodes VALUES(?,?,?,?,?,?,?,?)', rows)
    db.commit(); db.close()


class BindingTests(unittest.TestCase):
    def test_count_active_respects_ttl(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, 'b.sqlite')
            db = sqlite3.connect(p)
            db.execute('CREATE TABLE bindings(source TEXT PRIMARY KEY, host TEXT, assigned REAL)')
            db.executemany('INSERT INTO bindings VALUES(?,?,?)',
                           [('1.1.1.1', 'a', NOW - 60), ('2.2.2.2', 'a', NOW - 100),
                            ('3.3.3.3', 'b', NOW - 6 * 3600)])
            db.commit(); db.close()
            self.assertEqual(bindings.count_active(p, NOW), {'a': 2})

    def test_count_active_missing_table(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, 'empty.sqlite')
            sqlite3.connect(p).close()
            self.assertEqual(bindings.count_active(p, NOW), {})

    def test_fresh_filters_stale(self):
        store = {'hosts': {'a': {'count': 1, 'ts': NOW - 5}, 'b': {'count': 2, 'ts': NOW - 120}}}
        self.assertEqual(bindings.fresh(store, NOW), {'a': 1})

    def test_empty_node_beats_idle_but_occupied(self):
        util = {'a': 0.01, 'b': 0.01}
        counts = {'a': 3}
        self.assertEqual(bindings.rank(['a', 'b'], util, counts, '9.9.9.9', hashlib.sha256), 'b')

    def test_all_occupied_picks_lowest_count_then_util(self):
        util = {'a': 0.5, 'b': 0.1, 'c': 0.9}
        counts = {'a': 4, 'b': 2, 'c': 2}
        self.assertEqual(bindings.rank(['a', 'b', 'c'], util, counts, '9.9.9.9', hashlib.sha256), 'b')

    def test_hash_is_stable(self):
        util = {'a': 0.1, 'b': 0.1}
        first = bindings.rank(['a', 'b'], util, {}, '7.7.7.7', hashlib.sha256)
        for _ in range(5):
            self.assertEqual(bindings.rank(['a', 'b'], util, {}, '7.7.7.7', hashlib.sha256), first)


class ChooseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.db = os.path.join(d, 'nodes.sqlite')
        make_db(self.db, [
            ('n1', 'n1', '203.0.113.10', 10.0, 1, 'active', TOKEN, NOW - 1000),
            ('n2', 'n2', '203.0.113.11', 10.0, 1, 'active', TOKEN, NOW - 1000),
        ])
        self.metrics = os.path.join(d, 'metrics.json')
        json.dump({'sampled': NOW, 'nodes': {
            'n1': {'ip': '203.0.113.10', 'capacity': 10.0, 'load': 0.1, 'ts': NOW, 'received': NOW, 'tcp_source_ips': 5},
            'n2': {'ip': '203.0.113.11', 'capacity': 10.0, 'load': 0.2, 'ts': NOW, 'received': NOW, 'tcp_source_ips': 1},
        }}, open(self.metrics, 'w'))
        self.binds = os.path.join(d, 'bind.sqlite')
        db = sqlite3.connect(self.binds)
        db.execute('CREATE TABLE bindings(source TEXT PRIMARY KEY, host TEXT, assigned REAL)')
        db.execute('INSERT INTO bindings VALUES(?,?,?)', ('5.5.5.5', 'n1', NOW - 30))
        db.commit(); db.close()
        self.counts = os.path.join(d, 'counts.json')
        bindings.save(self.counts, {'hosts': {'203.0.113.10': {'count': 1, 'ts': NOW}}})

    def tearDown(self):
        self.tmp.cleanup()

    def test_new_client_prefers_fewer_client_ips(self):
        host = policy.choose('8.8.8.8', now=NOW, dbpath=self.binds, metpath=self.metrics,
                             nodespath=self.db, bindpath=self.counts, reportpath=None)
        self.assertEqual(host, '203.0.113.11')

    def test_stale_counts_are_ignored(self):
        bindings.save(self.counts, {'hosts': {'203.0.113.10': {'count': 1, 'ts': NOW - 120}}})
        host = policy.choose('8.8.8.8', now=NOW, dbpath=self.binds, metpath=self.metrics,
                             nodespath=self.db, bindpath=self.counts, reportpath=None)
        self.assertIn(host, ('203.0.113.10', '203.0.113.11'))


    def _reports(self, ages):
        d = os.path.join(self.tmp.name, 'reports')
        os.makedirs(d, exist_ok=True)
        for nid, age in ages.items():
            p = os.path.join(d, nid + '.json')
            open(p, 'w').write('{}')
            os.utime(p, (NOW - age, NOW - age))
        return d

    def _bind(self, source, host):
        db = sqlite3.connect(self.binds)
        db.execute('INSERT OR REPLACE INTO bindings VALUES(?,?,?)', (source, host, NOW - 30))
        db.commit(); db.close()

    def test_missed_report_revokes_lease(self):
        self._bind('5.5.5.5', '203.0.113.10')
        rd = self._reports({'n1': 30, 'n2': 1})
        host = policy.choose('5.5.5.5', now=NOW, dbpath=self.binds, metpath=self.metrics,
                             nodespath=self.db, bindpath=self.counts, reportpath=rd)
        self.assertEqual(host, '203.0.113.11')

    def test_all_silent_returns_none(self):
        self._bind('5.5.5.5', '203.0.113.10')
        rd = self._reports({'n1': 30, 'n2': 30})
        host = policy.choose('5.5.5.5', now=NOW, dbpath=self.binds, metpath=self.metrics,
                             nodespath=self.db, bindpath=self.counts, reportpath=rd)
        self.assertIsNone(host)

    def test_recovered_report_is_selectable_again(self):
        self._bind('5.5.5.5', '203.0.113.10')
        rd = self._reports({'n1': 1, 'n2': 60})
        host = policy.choose('5.5.5.5', now=NOW, dbpath=self.binds, metpath=self.metrics,
                             nodespath=self.db, bindpath=self.counts, reportpath=rd)
        self.assertEqual(host, '203.0.113.10')


    def test_weight_breaks_near_load_ties(self):
        util = {'a': 0.20, 'b': 0.21}
        clients = {'a': 2, 'b': 2}
        loads = {'a': 2.0, 'b': 2.1}
        self.assertEqual(bindings.rank_by_clients(['a', 'b'], util, clients, '9.9.9.9',
                                                   hashlib.sha256, weights={'a': 1, 'b': 10},
                                                   loads=loads), 'b')

    def test_weight_cannot_override_load_gap(self):
        util = {'a': 0.20, 'b': 0.50}
        clients = {'a': 2, 'b': 2}
        loads = {'a': 2.0, 'b': 5.0}
        self.assertEqual(bindings.rank_by_clients(['a', 'b'], util, clients, '9.9.9.9',
                                                   hashlib.sha256, weights={'a': 1, 'b': 10},
                                                   loads=loads), 'a')

    def test_equal_weight_falls_back_to_lower_load(self):
        util = {'a': 0.20, 'b': 0.21}
        clients = {'a': 2, 'b': 2}
        loads = {'a': 2.0, 'b': 2.1}
        self.assertEqual(bindings.rank_by_clients(['a', 'b'], util, clients, '9.9.9.9',
                                                   hashlib.sha256, weights={'a': 5, 'b': 5},
                                                   loads=loads), 'a')


class TransferTests(unittest.TestCase):
    def _doc(self, clients_a):
        return {'sampled': NOW, 'nodes': {
            'a': {'ip': '203.0.113.10', 'capacity': 10.0, 'load': 9.0, 'ts': NOW, 'received': NOW,
                  'high': 3, 'low': 0, 'tcp_client_ips': clients_a},
            'b': {'ip': '203.0.113.11', 'capacity': 10.0, 'load': 1.0, 'ts': NOW, 'received': NOW,
                  'high': 0, 'low': 3, 'tcp_client_ips': 0},
        }}

    def _nodes(self):
        return {'203.0.113.10': ('a', 'active', 10.0, NOW - 1000, 1),
                '203.0.113.11': ('b', 'active', 10.0, NOW - 1000, 1)}

    def test_last_client_is_not_moved(self):
        host, persist = policy.decide('5.5.5.5', ('203.0.113.10', NOW - 100), self._nodes(),
                                      self._doc(1), NOW, None, {'a': True, 'b': True})
        self.assertEqual((host, persist), ('203.0.113.10', False))

    def test_move_when_one_client_remains(self):
        host, persist = policy.decide('5.5.5.5', ('203.0.113.10', NOW - 100), self._nodes(),
                                      self._doc(2), NOW, None, {'a': True, 'b': True})
        self.assertEqual((host, persist), ('203.0.113.11', True))


if __name__ == '__main__':
    unittest.main()
