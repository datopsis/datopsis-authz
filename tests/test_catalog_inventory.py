"""Immutable source inventory and required secure-behaviour route matrix."""
import json
from pathlib import Path
import unittest


class CatalogInventory(unittest.TestCase):
    def test_every_pinned_issuance_route_has_a_contract(self):
        inventory=json.loads(Path('evaluation/d2/routes.json').read_text())
        pin=inventory['lakekeeper_commit']
        self.assertEqual(len(pin),40)
        # A source upgrade cannot silently retain this reviewed inventory.
        for dependency in ('lakekeeper =','lakekeeper-storage-postgres ='):
            line=next(s for s in Path('Cargo.toml').read_text().splitlines() if s.startswith(dependency))
            self.assertIn('rev = "'+pin+'"',line)
        routes=inventory['issuance_routes']
        self.assertEqual(len(routes),11)
        self.assertEqual(len({(r['method'],r['path']) for r in routes}),11)
        self.assertEqual(sorted(r['kind'] for r in routes),sorted(['config','load','credentials','create','register','view','view','view','generic','generic','generic']))
        self.assertIn("routes.json",Path('evaluation/d2/contracts.py').read_text())
