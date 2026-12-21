import asyncio
import unittest
from unittest.mock import AsyncMock, Mock, patch

from electrum_dash.dash_net import DashNet
from electrum_dash.dash_msg import DashSMLEntry
from electrum_dash.protx_list import MNList
from electrum_dash.constants import CHUNK_SIZE


class ProTxListTestCase(unittest.TestCase):
    def test_calc_max_height(self):
        for base_height in [0, 1, 2, 3,
                            CHUNK_SIZE - 3, CHUNK_SIZE - 2,
                            CHUNK_SIZE - 1, CHUNK_SIZE,
                            CHUNK_SIZE + 1, CHUNK_SIZE + 2,
                            CHUNK_SIZE + 3,
                            2*CHUNK_SIZE - 3, 2*CHUNK_SIZE - 2,
                            2*CHUNK_SIZE - 1, 2*CHUNK_SIZE,
                            2*CHUNK_SIZE + 1, 2*CHUNK_SIZE + 2,
                            2*CHUNK_SIZE + 3]:
            for delta in [1, 2, 3,
                          CHUNK_SIZE - 3, CHUNK_SIZE - 2,
                          CHUNK_SIZE - 1, CHUNK_SIZE,
                          CHUNK_SIZE + 1, CHUNK_SIZE + 2,
                          CHUNK_SIZE + 3,
                          2*CHUNK_SIZE - 3, 2*CHUNK_SIZE - 2,
                          2*CHUNK_SIZE - 1, 2*CHUNK_SIZE,
                          2*CHUNK_SIZE + 1, 2*CHUNK_SIZE + 2,
                          2*CHUNK_SIZE + 3]:
                height = base_height + delta
                calc_height = MNList.calc_max_height(base_height, height)
                assert 0 < (calc_height - base_height) <= CHUNK_SIZE
                if (height - base_height) > CHUNK_SIZE:
                    assert (calc_height + 1) % CHUNK_SIZE == 0

    def test_extended_evonode(self):
        # Mainnet protx.diff at height 2592326.
        entry = {
            'nVersion': 3,
            'nType': 1,
            'proRegTxHash': '3e596421618da23ec6700771c2f4cf819fd9ddec753f7889c96f7d1ecb6f9c40',
            'confirmedHash': '000000000000001139f2d742383bcb7824a2297a12ee305e260f85b9c947bb44',
            'addresses': {'core_p2p': ['149.28.241.190:9999'],
                          'platform_p2p': ['149.28.241.190:26656'],
                          'platform_https': ['149.28.241.190:443']},
            'pubKeyOperator': 'a18ab76ac05b494c300ba486a745cf6a34598d297f24a1db01750241630e9f04423a0b9f28d6557b87ee459e0759c29d',
            'votingAddress': 'XgXvrB96ppgkJnDw6uVf4ugXJnJBUdMyg3',
            'isValid': True,
            'platformNodeID': 'ee9ab93559e6e931d7dbcf269e1ea8446e7068e5',
        }
        mn = DashSMLEntry.from_dict(entry)
        # One IPv4 service per purpose, ports in network byte order.
        expected = bytes.fromhex('0103 0001 010104951cf1be270f'
                                    '0101 010104951cf1be6820'
                                    '0201 010104951cf1be01bb')
        assert mn.netInfo == expected
        assert mn.serialize()[64:64 + len(expected)] == expected
        assert mn.serialize().endswith(b'\x01\x00' + bytes.fromhex(entry['platformNodeID'])[::-1])
        assert len(mn.serialize()) == 64 + len(expected) + 48 + 20 + 1 + 2 + 20
        cached = DashSMLEntry.from_hex(mn.serialize(as_hex=True, include_version=True))
        assert cached == mn
        assert DashSMLEntry.from_dict(mn.as_dict()) == mn

        entry['nVersion'] = 2
        del entry['addresses']['platform_p2p']
        legacy = DashSMLEntry.from_dict(entry)
        assert legacy.serialize()[-22:-20] == b'\xbb\x01'
        assert DashSMLEntry.from_dict(legacy.as_dict()) == legacy


class MasternodeSyncTest(unittest.TestCase):
    def test_initial_snapshot_and_tip(self):
        loop = asyncio.new_event_loop()
        self.addCleanup(loop.close)
        net = Mock()
        net.network.get_local_height.return_value = 2592326
        mn_list = net.network.mn_list
        mn_list.LLMQ_OFFSET = MNList.LLMQ_OFFSET
        mn_list.llmq_height = 0
        mn_list.sent_getmnlistd = asyncio.Queue(1)
        peer = Mock()
        peer.getmnlistd = AsyncMock()
        net.get_random_peer = AsyncMock(return_value=peer)
        with patch('electrum_dash.dash_net.util.trigger_callback'):
            loop.run_until_complete(DashNet.getmnlistd(net))
            snapshot = 2592326 - MNList.LLMQ_OFFSET
            peer.getmnlistd.assert_awaited_once_with(0, snapshot)
            assert mn_list.sent_getmnlistd.get_nowait() == (0, snapshot)
            mn_list.protx_height = snapshot
            loop.run_until_complete(DashNet.getmnlistd(net, get_mns=True))
            peer.getmnlistd.assert_awaited_with(snapshot, 2592326)
