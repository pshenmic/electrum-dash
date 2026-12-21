import json
import unittest

from electrum_dash.dash_tx import DashTxError, ProTxBase, SPEC_TX_NAMES
from electrum_dash.transaction import SerializationError, Transaction


# Wire fixtures cross-checked with Dash Core v24.0.0 dash-tx -json.
# Synthetic signatures exercise encoding only.
PRO_HASH = '11' * 32
INPUTS = '22' * 32
OPERATOR = '00' * 48
VOTING = '33' * 20
NODE_ID = '44' * 20
SIG = '55' * 65
SIGS = SIG + '66' * 65
BLS_SIG = '00' * 96
P2PKH = '1976a914' + '77' * 20 + '88ac'
P2SH = '17a914' + '88' * 20 + '87'
PAYOUTS = '02' + P2PKH + '7017' + P2SH + 'a00f'
CORE_ADDRESS = '0001010104c0000201270f'
EVO_ADDRESSES = ('0103' + CORE_ADDRESS + '0101010104c00002016820'
                 + '0202010104c000020101bb020b6578616d706c652e6f726701bb')
SHARE = '00743ba40b000000' + P2PKH + '00' + '99' * 20
SHARE_2 = '00743ba40b000000' + P2SH + P2PKH + 'aa' * 20
PAYLOADS = {
    1: ('030000000000' + '00' * 36 + '0101' + CORE_ADDRESS + 'bb' * 20
        + OPERATOR + VOTING + '0000' + PAYOUTS + '02' + SHARE + SHARE_2
        + SIGS + '90010000' + '1027000000000000' + INPUTS + '00'),
    2: '03000100' + PRO_HASH + EVO_ADDRESSES + P2SH + INPUTS + NODE_ID + BLS_SIG,
    3: '0300' + PRO_HASH + '0000' + OPERATOR + VOTING + PAYOUTS + INPUTS + '41' + SIG,
    4: '0300' + PRO_HASH + '0100' + INPUTS + BLS_SIG,
    8: '0202' + '0100000000000000' + P2PKH + '0200000000000000' + P2SH,
    9: '02' + '01' * 8 + '02' * 4 + 'ab' * 36 + BLS_SIG,
    10: '0100' + PRO_HASH + '0100' + '02' + SIGS,
    11: '0100' + PRO_HASH + '0100' + P2SH + INPUTS + '41' + SIG,
    12: '0100' + PRO_HASH + OPERATOR + VOTING + INPUTS + '02' + SIGS,
}


CORE_TXIDS = {
    1: '21b61befc2ecaafef5e53f4c603b92e60727239205773856ced87b950b6debc3',
    2: '1b9424a492e0480506791803056a9e1537c206483ffdc80c3e2e4fcd3c4983fa',
    3: 'c075be62b564c7d5869396bc1240db9dfd4d7d792af9615af52c5efaa7fb7ea2',
    4: 'e2a24096029f189860b51236f1e33fae1cc6260fd43df6251ce48717f952449a',
    8: '3e8f6a9d1815f4af7a9e57e6d26546596d9269b5c9d6548fea7d20b9fc61b8ff',
    9: 'aa81007ae70099cfa19f4b859c3ad2332a65da1459d3a1e06cd7515675b8f4f5',
    10: 'e4972c024e6328a942aa13562058094518ba797b58b1e7008e8d36a0971a6736',
    11: 'd877bdd595bc7f1e5b3e4b11ab27300f4c7b5c96ba7b4dcd58160395a0c290cb',
    12: '006e90f9c0da9708126854276c6dad41cd80d89e025d22e651008b076d685af3',
}


def wire_tx(kind, payload):
    vin = '00' if kind == 9 else '01' + 'aa' * 32 + '0000000000ffffffff'
    size = len(payload) // 2
    length = f'{size:02x}' if size < 253 else 'fd' + size.to_bytes(2, 'little').hex()
    return f'0300{kind:02x}00' + vin + '010100000000000000015100000000' + length + payload


class TestCoreV24(unittest.TestCase):
    def test_wire_formats(self):
        for kind, payload in PAYLOADS.items():
            with self.subTest(kind=kind):
                raw = wire_tx(kind, payload)
                tx = Transaction(raw)
                self.assertEqual(tx.txid(), CORE_TXIDS[kind])
                self.assertEqual(tx.serialize_to_network(), raw)
                self.assertEqual(tx.extra_payload.to_hex_str(), payload)
                self.assertIn(kind, SPEC_TX_NAMES)
                restored = ProTxBase.from_hex_str(kind, payload)
                self.assertEqual(restored.serialize(), bytes.fromhex(payload))
                self.assertEqual(json.loads(json.dumps(tx.to_json()))['extra_payload'],
                                 restored._asdict())

    def test_mainnet_evonode_registration(self):
        raw = (
            '0300010001ab8bee83a04ec9af79eadc72f94870ca1f507378753da080241d7082438527'
            'f2000000006a47304402202120c9c9f33ebcf328208fabbbfe94285e9e42959cca90128d'
            '93646ac9d2d3b40220257582dc915cb7b815775abc7f63c19f834799f1b490144f865bca'
            '4beba27ac601210345a3b3b6baabb3825b21cf37835eb20f5f5f38d77bbbb0b5e10a8b5b'
            'eeb1db2dfeffffff010bff0a00000000001976a9148e5eedfa911f6ab9810eee0c1fb514'
            '1556adb60988ac00000000fd4701030001000000a5841c5cb0d036b81bec4e3a1fce2993'
            '48b1ddc431c36f10db7100fb83b047990000000001030001010104cfb4daf5270f010101'
            '0104cfb4daf568200201010104cfb4daf501bb03d75a42ae88323cba7e7ffa15f2a4b18b'
            'c0df09a290441a7bf2fcf64eabf5b7d9f29b247a4ffd359a239882a2a764e8e42d14120c'
            'f2b60576e2847248e4b6a819811ada40cffae6321f6e7cb1155829b2664652b7711a7e00'
            '00011976a91427ca8a6e2f9e1e3b732e6f6d087ba5e6e309ebfa88ac1027000000000000'
            '000000000000009fef44b47bc370211c9418662c1f924c2c8acc9e9520f41406d1da1609'
            '19ce2bc68696b08a74e66556964073eb1b1a7746a76be7411ffc842eb9cdcf9e4af8d641'
            '696fb8eab77b09c721c8177454ecae1e04c65abcc524b716ee01f62a16f5446617f9b3a5'
            '4331d8ea43277aac0f385347be1fd7ad63'
        )
        tx = Transaction(raw)
        self.assertEqual(tx.txid(), 'e2f9d5def9b680ed02f3dd8b60033153d480a7b3849feb73ff8546ae28f89ba9')
        self.assertEqual(tx.extra_payload.type, 1)
        self.assertEqual(len(tx.extra_payload.platformNodeID), 20)
        self.assertEqual(tx.extra_payload.shares, [])
        self.assertEqual(tx.serialize_to_network(), raw)

    def test_shared_registration(self):
        reg = ProTxBase.from_hex_str(1, PAYLOADS[1])
        self.assertEqual([p.reward for p in reg.payouts], [6000, 4000])
        self.assertEqual(reg.shares[0].scriptReward, b'')
        self.assertEqual(reg.shares[1].scriptReward.hex(), P2PKH[2:])
        self.assertEqual(reg.joinSigs[0].hex(), SIG)
        self.assertEqual(reg.earlyPeriodBlocks, 400)
        self.assertEqual(reg.earlyPenalty, 10000)
        reg.joinSigs.pop()
        with self.assertRaises(DashTxError):
            reg.serialize()

    def test_dissolve_signature_modes(self):
        unilateral = '0100' + PRO_HASH + '0100' + '01' + SIG
        for payload, count in [(unilateral, 1), (PAYLOADS[10], 2)]:
            dis = ProTxBase.from_hex_str(10, payload)
            self.assertEqual(dis.actorIndex, 1)
            self.assertEqual(len(dis.signatures), count)
            self.assertEqual(dis.to_hex_str(), payload)

    def test_invalid_payloads(self):
        for kind, payload in PAYLOADS.items():
            with self.subTest(kind=kind):
                with self.assertRaises(SerializationError):
                    Transaction(wire_tx(kind, payload[:-2])).deserialize()
                with self.assertRaises(DashTxError):
                    Transaction(wire_tx(kind, payload + '00')).deserialize()
        for kind in (1, 2, 3, 4, 10, 11, 12):
            with self.assertRaises(DashTxError):
                ProTxBase.from_hex_str(kind, '0400' + PAYLOADS[kind][4:])
