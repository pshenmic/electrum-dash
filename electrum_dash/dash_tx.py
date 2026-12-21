#!/usr/bin/env python
# -*- coding: utf-8 -*-
#
# Dash-Electrum - lightweight Dash client
# Copyright (C) 2018 Dash Developers
#
# Permission is hereby granted, free of charge, to any person
# obtaining a copy of this software and associated documentation files
# (the "Software"), to deal in the Software without restriction,
# including without limitation the rights to use, copy, modify, merge,
# publish, distribute, sublicense, and/or sell copies of the Software,
# and to permit persons to whom the Software is furnished to do so,
# subject to the following conditions:
#
# The above copyright notice and this permission notice shall be
# included in all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
# NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
# BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
# ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
# CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

import struct
from collections import namedtuple
from enum import IntEnum
from ipaddress import ip_address, IPv6Address
from bls_py import bls

from .util import bh2u, bfh
from .bitcoin import COIN
from .crypto import sha256d
from .i18n import _

from .blspy_wrapper import BasicSchemeMPL, G1Element, G2Element, PrivateKey

def tx_header_to_tx_type(tx_header_bytes):
    tx_header = struct.unpack('<I', tx_header_bytes)[0]
    tx_type = (tx_header >> 16)
    if tx_type and (tx_header & 0x0000ffff) < 3:
        tx_type = 0
    return tx_type


def serialize_ip(ip):
    if ip.version == 4:
        return b'\x00'*10 + b'\xff'*2 + ip.packed
    else:
        return ip.packed


def service_to_ip_port(service):
    '''Convert str service to ipaddress, port tuple'''
    if ']' in service:                  # IPv6
        ip, port = service.split(']')
        ip = ip[1:]                     # remove opening square bracket
        port = port[1:]                 # remove colon before portnum
    else:                               # IPv4
        ip, port = service.split(':')
    return ip_address(ip), int(port)


def str_ip(ip):
    if type(ip) == IPv6Address and ip.ipv4_mapped:
        return str(ip.ipv4_mapped)
    else:
        return str(ip)


def to_compact_size(size):
    if size < 0:
        raise ValueError('Wroing size arg, must be >= 0')
    elif size < 253:
        return bytes([size])
    elif size < 2**16:
        return b'\xfd' + struct.pack('<H', size)
    elif size < 2**32:
        return b'\xfe' + struct.pack('<I', size)
    else:
        return b'\xff' + struct.pack('<Q', size)


def to_varbytes(_bytes):
    return to_compact_size(len(_bytes)) + _bytes


def read_varbytes(vds):
    return vds.read_bytes(vds.read_compact_size())


def read_outpoint(vds):
    return TxOutPoint.read_vds(vds)


def read_uint16_nbo(vds):
    (i,) = struct.unpack_from('>H', vds.input, vds.read_cursor)
    vds.read_cursor += struct.calcsize('>H')
    return i


class DashTxError(Exception):
    """Thrown when there's a problem with Dash serialize/deserialize"""


def read_net_info(vds):
    from .transaction import SerializationError

    # Retain all endpoints for hashing, including networks we cannot dial.
    start = vds.read_cursor
    if vds.read_uchar() != 1:
        raise SerializationError('Unknown ExtNetInfo version')
    ip, port, https_port = ip_address('::'), 0, None
    previous = -1
    for _ in range(vds.read_compact_size()):
        purpose = vds.read_uchar()
        if not previous < purpose <= 2:
            raise SerializationError('Invalid ExtNetInfo purpose')
        previous = purpose
        for index in range(vds.read_compact_size()):
            kind = vds.read_uchar()
            if kind not in (1, 2):
                raise SerializationError('Unknown ExtNetInfo address type')
            network = vds.read_uchar() if kind == 1 else None
            raw = vds.read_bytes(vds.read_compact_size())
            endpoint_port = int.from_bytes(vds.read_bytes(2), 'big')
            if purpose == 0 and index == 0 and network in (1, 2):
                ip, port = ip_address(raw), endpoint_port
            elif purpose == 2 and index == 0:
                https_port = endpoint_port
    return bytes(vds.input[start:vds.read_cursor]), ip, port, https_port


class ProTxService (namedtuple('ProTxService', 'ip port')):
    '''Class representing Masternode service'''
    def __str__(self):
        if not self.ip:
            return '%s:%s' % (self.ip, self.port)
        ip = ip_address(self.ip)
        if ip.version == 4:
            return '%s:%s' % (self.ip, self.port)
        else:
            return '[%s]:%s' % (self.ip, self.port)

    def _asdict(self):
        return {'ip': self.ip, 'port': self.port}


# https://dash-docs.github.io/en/developer-reference#outpoint
class TxOutPoint(namedtuple('TxOutPoint', 'hash index')):
    '''Class representing tx input outpoint'''
    def __str__(self):
        d = self._asdict()
        return '%s:%s' % (d['hash'], d['index'])

    @property
    def is_null(self):
        return self.hash == b'\x00'*32 and self.index == -1

    @property
    def hash_is_null(self):
        return self.hash == b'\x00'*32

    def serialize(self):
        assert len(self.hash) == 32, \
            f'{len(self.hash)} not 32'
        index = 0xffffffff if self.index == -1 else self.index
        return (
            self.hash +                         # hash
            struct.pack('<I', index)            # index
        )

    @classmethod
    def read_vds(cls, vds):
        o_hash = vds.read_bytes(32)             # hash
        o_index = vds.read_uint32()             # index
        if o_index == 0xffffffff:
            o_index = -1
        return TxOutPoint(o_hash, o_index)

    def _asdict(self):
        return {
            'hash': bh2u(self.hash[::-1]) if self.hash else '',
            'index': self.index,
        }


class CTxIn(namedtuple('CTxIn', 'hash index scriptSig sequence')):
    '''Class representing tx input'''

    def __str__(self):
        return (
            f"CTxIn: {bh2u(self.hash[::-1])}:{self.index}, "
            f"scriptSig={self.scriptSig}, "
            f"sequence={self.sequence}"
        )

    @classmethod
    def read_vds(cls, vds):
        h = vds.read_bytes(32)                  # hash
        idx = vds.read_uint32()                 # index
        slen = vds.read_compact_size()
        scriptSig = vds.read_bytes(slen)        # scriptSig
        sequence = vds.read_uint32()            # sequence
        return CTxIn(h, idx, scriptSig, sequence)

    def serialize(self):
        assert len(self.hash) == 32, \
            f'{len(self.hash)} not 32'
        return (
            self.hash +                         # hash
            struct.pack('<I', self.index) +     # index
            to_varbytes(self.scriptSig) +       # scriptSig
            struct.pack('<I', self.sequence)    # sequence
        )


class CTxOut(namedtuple('CTxOut', 'value scriptPubKey')):
    '''Class representing tx output'''

    def __str__(self):
        return (
            f"CTxOut: {bh2u(self.hash[::-1])}:{self.index}, "
            f"scriptPubKey={self.scriptPubKey}, "
            f"sequence={self.sequence}"
        )

    @classmethod
    def read_vds(cls, vds):
        value = vds.read_int64()                # value
        slen = vds.read_compact_size()
        scriptPubKey = vds.read_bytes(slen)     # scriptPubKey
        return CTxOut(value, scriptPubKey)

    def serialize(self):
        return (
            struct.pack('<q', self.value) +     # value
            to_varbytes(self.scriptPubKey)      # scriptPubKey
        )


# https://github.com/dashpay/dips/blob/master/dip-0002-special-transactions.md
class ProTxBase:
    '''Base Class representing DIP2 Special Transactions'''
    def __init__(self, *args, **kwargs):
        if args and not kwargs:
            argsl = list(args)
            for f in self.__slots__:
                setattr(self, f, argsl.pop(0))
        elif kwargs and not args:
            for f in self.__slots__:
                setattr(self, f, kwargs[f])
        else:
            raise ValueError('__init__ works with all args or all kwargs')

    def _asdict(self):
        def encode(value):
            if isinstance(value, (bytes, bytearray)):
                return bh2u(value)
            if isinstance(value, (TxOutPoint, ProTxBase)):
                return value._asdict()
            if isinstance(value, (list, tuple)):
                return [encode(item) for item in value]
            return value

        return {key: encode(getattr(self, key)) for key in self.__slots__}

    @classmethod
    def from_hex_str(cls, tx_type, hex_str):
        if tx_type == STANDARD_TX:
            return b''
        raw = bfh(hex_str)
        if tx_type not in SPEC_TX_HANDLERS:
            return raw
        return _decode_payload(tx_type, raw)

    def to_hex_str(self):
        return bh2u(self.serialize())

    def update_with_tx_data(self, *args, **kwargs):
        '''Update spec tx data based on main tx data inputs/outputs changes'''

    def check_after_tx_prepared(self, *args, **kwargs):
        '''Check spec tx after inputs/outputs is set (can rise error msg)'''

    def update_before_sign(self, *args, **kwargs):
        '''Update spec tx signature when password is accessible'''


class DashProRegTx(ProTxBase):
    """Class representing DIP3 ProRegTx"""

    __slots__ = (
        "version type mode collateralOutpoint "
        "ipAddress port KeyIdOwner PubKeyOperator "
        "KeyIdVoting operatorReward scriptPayout "
        "inputsHash "
        "platformNodeID platformP2PPort platformHTTPPort "
        "payloadSig"
    ).split()

    def __init__(self, *args, **kwargs):
        super(DashProRegTx, self).__init__(*args, **kwargs)
        self.payload_sig_msg_part = ""

    def __str__(self):
        return (
            "ProRegTx Version: %s\n"
            "type: %s, mode: %s\n"
            "collateral: %s\n"
            "ipAddress: %s, port: %s\n"
            "KeyIdOwner: %s\n"
            "PubKeyOperator: %s\n"
            "KeyIdVoting: %s\n"
            "operatorReward: %s\n"
            "scriptPayout: %s\n"
            % (
                self.version,
                self.type,
                self.mode,
                self.collateralOutpoint,
                self.ipAddress,
                self.port,
                bh2u(self.KeyIdOwner),
                bh2u(self.PubKeyOperator),
                bh2u(self.KeyIdVoting),
                self.operatorReward,
                bh2u(self.scriptPayout),
            )
        )

    def serialize(self, full=True):
        # --- sanity checks for base fields ---
        assert len(self.KeyIdOwner) == 20, f"{len(self.KeyIdOwner)} not 20"
        assert len(self.PubKeyOperator) == 48, f"{len(self.PubKeyOperator)} not 48"
        assert len(self.KeyIdVoting) == 20, f"{len(self.KeyIdVoting)} not 20"
        assert len(self.inputsHash) == 32, f"{len(self.inputsHash)} not 32"

        # --- serialize ipAddress/port ---
        if self.ipAddress:
            ip_obj = ip_address(self.ipAddress)
            ip_bytes = serialize_ip(ip_obj)
            port = int(self.port)
        else:
            ip_bytes = b"\x00" * 16
            port = 0

        # --- evo node validation (type == 1) ---
        if getattr(self, "type", 0) == 1:
            platform_id = getattr(self, "platformNodeID", b"") or b""
            if len(platform_id) != 20:
                raise ValueError("platformNodeID must be exactly 20 bytes for evolution masternode")

            p2p_port = getattr(self, "platformP2PPort", None)
            http_port = getattr(self, "platformHTTPPort", None)

            if p2p_port is None or not (1 <= int(p2p_port) <= 65535):
                raise ValueError(f"Invalid platformP2PPort: {p2p_port}")
            if http_port is None or not (1 <= int(http_port) <= 65535):
                raise ValueError(f"Invalid platformHTTPPort: {http_port}")

            if int(p2p_port) == int(http_port):
                raise ValueError("platformP2PPort and platformHTTPPort must differ")

        # payloadSig must be encoded as varbytes on wire.
        # If signature is empty, it is encoded as CompactSize(0) which is a single 0x00 byte.
        # When full=False (hashing for signing), payloadSig must be excluded entirely.
        payload_sig_bytes = to_varbytes(self.payloadSig) if full else b""

        out = bytearray()
        out += struct.pack("<H", int(self.version))  # version
        out += struct.pack("<H", int(self.type))  # type
        out += struct.pack("<H", int(self.mode))  # mode
        out += self.collateralOutpoint.serialize()  # collateralOutpoint
        out += ip_bytes  # ipAddress
        out += struct.pack(">H", int(port))  # port (network byte order)
        out += self.KeyIdOwner  # KeyIdOwner
        out += self.PubKeyOperator  # PubKeyOperator
        out += self.KeyIdVoting  # KeyIdVoting
        out += struct.pack("<H", int(self.operatorReward))  # operatorReward
        out += to_varbytes(self.scriptPayout)  # scriptPayout
        out += self.inputsHash  # inputsHash

        # --- evo node extra fields (type == 1) ---
        if getattr(self, "type", 0) == 1:
            platform_id = getattr(self, "platformNodeID", b"") or b""
            out += platform_id
            # NOTE: Keep LE here for now to match existing behavior until LE/BE is clarified
            out += struct.pack("<H", int(self.platformP2PPort))
            out += struct.pack("<H", int(self.platformHTTPPort))

        out += payload_sig_bytes  # payloadSig (varbytes)
        return bytes(out)

    @classmethod
    def read_vds(cls, vds):
        version = vds.read_uint16()  # version
        mn_type = vds.read_uint16()  # type
        mode = vds.read_uint16()  # mode
        collateralOutpoint = read_outpoint(vds)  # collateralOutpoint
        ip_bytes = vds.read_bytes(16)  # ipAddress
        port = read_uint16_nbo(vds)  # port
        KeyIdOwner = vds.read_bytes(20)  # KeyIdOwner
        PubKeyOperator = vds.read_bytes(48)  # PubKeyOperator
        KeyIdVoting = vds.read_bytes(20)  # KeyIdVoting
        operatorReward = vds.read_uint16()  # operatorReward
        scriptPayout = read_varbytes(vds)  # scriptPayout
        inputsHash = vds.read_bytes(32)  # inputsHash

        platformNodeID = b""
        platformP2PPort = 0
        platformHTTPPort = 0

        # --- evo node extra fields (type == 1), if present ---
        if mn_type == 1:
            remaining = len(vds.input) - vds.read_cursor
            # Need at least 24 bytes for platform fields + at least 1 byte for payloadSig CompactSize
            if remaining >= 20 + 2 + 2 + 1:
                platformNodeID = vds.read_bytes(20)
                # NOTE: Keep LE here for now to match serialize() until LE/BE is clarified
                platformP2PPort = vds.read_uint16()
                platformHTTPPort = vds.read_uint16()

        # payloadSig is varbytes in practice and can be empty.
        payloadSig = read_varbytes(vds)

        ip_obj = ip_address(bytes(ip_bytes))
        ip_str = str(ip_obj.ipv4_mapped) if ip_obj.ipv4_mapped else str(ip_obj)

        return DashProRegTx(
            version,
            mn_type,
            mode,
            collateralOutpoint,
            ip_str,
            port,
            KeyIdOwner,
            PubKeyOperator,
            KeyIdVoting,
            operatorReward,
            scriptPayout,
            inputsHash,
            platformNodeID,
            platformP2PPort,
            platformHTTPPort,
            payloadSig,
        )

    def update_with_tx_data(self, tx):
        if self.collateralOutpoint.hash_is_null:
            target_value = (4000 * COIN) if getattr(self, "type", 0) == 1 else (1000 * COIN)

            found_idx = -1
            for i, o in enumerate(tx.outputs()):
                if o.value == target_value:
                    found_idx = i
                    break
            if found_idx >= 0:
                self.collateralOutpoint = TxOutPoint(b"\x00" * 32, found_idx)

        outpoints = [
            TxOutPoint(bfh(i.prevout.txid.hex())[::-1], i.prevout.out_idx)
            for i in tx.inputs()
        ]
        self.inputsHash = sha256d(b"".join(o.serialize() for o in outpoints))

    def check_after_tx_prepared(self, tx):
        outpoints = [
            TxOutPoint(bfh(i.prevout.txid.hex())[::-1], i.prevout.out_idx)
            for i in tx.inputs()
        ]

        outpoints_str = [str(o) for o in outpoints]
        if str(self.collateralOutpoint) in outpoints_str:
            raise DashTxError(
                "Collateral outpoint used as ProRegTx input.\n"
                "Please select coins to spend at Coins tab "
                "of freeze collateral at Addresses tab."
            )

    def update_before_sign(self, tx, wallet, password):
        if self.payloadSig == b"":
            return

        coins = wallet.get_utxos(
            domain=None,
            excluded_addresses=False,
            mature_only=True,
            confirmed_funding_only=True,
        )

        c_hash = bh2u(self.collateralOutpoint.hash[::-1])
        c_index = self.collateralOutpoint.index
        coins = list(
            filter(
                lambda x: (x.prevout.txid.hex() == c_hash and x.prevout.out_idx == c_index),
                coins,
            )
        )

        if len(coins) == 1:
            # --- evo collateral validation (requires knowing UTXO amount) ---
            if getattr(self, "type", 0) == 1:
                if int(coins[0].value_sats()) != 4000 * COIN:
                    raise DashTxError("Evolution masternode requires 4000 DASH collateral")

            coll_address = coins[0].address
            payload_hash = bh2u(sha256d(self.serialize(full=False))[::-1])
            payload_sig_msg = self.payload_sig_msg_part + payload_hash
            self.payloadSig = wallet.sign_message(coll_address, payload_sig_msg, password)


class DashProUpServTx(ProTxBase):
    """Class representing DIP3 ProUpServTx"""

    __slots__ = (
        "version proTxHash ipAddress port "
        "scriptOperatorPayout inputsHash "
        "payloadSig mn_type "
        "platformNodeID platformP2PPort platformHTTPPort"
    ).split()

    def __str__(self):
        res = f"ProUpServTx Version: {self.version}\n"

        if getattr(self, "mn_type", None) is not None:
            res += f"Masternode type: {self.mn_type}\n"

        res += (
            f"proTxHash: {bh2u(self.proTxHash[::-1])}\n"
            f"ipAddress: {self.ipAddress}, port: {self.port}\n"
        )

        if self.scriptOperatorPayout:
            res += f"scriptOperatorPayout: {bh2u(self.scriptOperatorPayout)}\n"

        if self.version >= 2 and getattr(self, "mn_type", 0) == 1:
            node_id = getattr(self, "platformNodeID", b"") or b""
            if node_id:
                res += f"platformNodeID: {bh2u(node_id)}\n"
                res += f"platformP2PPort: {getattr(self, 'platformP2PPort', 0)}\n"
                res += f"platformHTTPPort: {getattr(self, 'platformHTTPPort', 0)}\n"

        return res

    def serialize(self, full=True):
        """
        Serialize ProUpServTx extra payload.

        v1:
          version (u16 LE)
          proTxHash (32)
          ipAddress (16)
          port (u16 BE)
          scriptOperatorPayout (varbytes)
          inputsHash (32)
          payloadSig (varbytes)

        v2+:
          version (u16 LE)
          mn_type (u16 LE)
          proTxHash (32)
          ipAddress (16)
          port (u16 BE)
          scriptOperatorPayout (varbytes)
          inputsHash (32)
          [platformNodeID (20) + platformP2PPort (2) + platformHTTPPort (2)] if mn_type == 1 and platformNodeID set
          payloadSig (raw bytes, 90 or 96)
        """
        assert len(self.proTxHash) == 32, f"{len(self.proTxHash)} not 32"
        assert len(self.inputsHash) == 32, f"{len(self.inputsHash)} not 32"

        ip_obj = ip_address(self.ipAddress)
        ip_bytes = serialize_ip(ip_obj)
        assert len(ip_bytes) == 16, "serialized IP must be 16 bytes"

        script = self.scriptOperatorPayout or b""

        out = bytearray()
        out += struct.pack("<H", self.version)

        if self.version >= 2:
            if getattr(self, "mn_type", None) is None:
                raise ValueError("mn_type is required for ProUpServTx version >= 2")
            out += struct.pack("<H", self.mn_type)

        out += self.proTxHash
        out += ip_bytes
        out += struct.pack(">H", self.port)
        out += to_varbytes(script)
        out += self.inputsHash

        # Optional platform fields (v2+ and mn_type == 1)
        if self.version >= 2 and getattr(self, "mn_type", 0) == 1:
            node_id = getattr(self, "platformNodeID", b"") or b""
            p2p = getattr(self, "platformP2PPort", 0)
            http = getattr(self, "platformHTTPPort", 0)

            # Write platform fields only if node_id is present
            if node_id:
                if len(node_id) != 20:
                    raise ValueError("platformNodeID must be 20 bytes")
                if not (1 <= int(p2p) <= 65535):
                    raise ValueError("Invalid platformP2PPort")
                if not (1 <= int(http) <= 65535):
                    raise ValueError("Invalid platformHTTPPort")
                if int(p2p) == int(http):
                    raise ValueError("Platform ports must differ")

                out += node_id

                # NOTE: These ports are written as LE here to match existing Electrum-Dash behavior/tests.
                out += struct.pack("<H", int(p2p))
                out += struct.pack("<H", int(http))

        # Signature
        if not full:
            sig_part = b""
        else:
            if self.version < 2:
                sig_part = to_varbytes(self.payloadSig or b"")
            else:
                sig_len = len(self.payloadSig or b"")
                if sig_len not in (90, 96):
                    raise ValueError(f"payloadSig length must be 90 or 96 (got {sig_len})")
                sig_part = self.payloadSig

        out += sig_part
        return bytes(out)

    @classmethod
    def read_vds(cls, vds):
        version = vds.read_uint16()
        mn_type = None

        if version >= 2:
            mn_type = vds.read_uint16()

        proTxHash = vds.read_bytes(32)
        ip_bytes = vds.read_bytes(16)
        port = read_uint16_nbo(vds)
        scriptOperatorPayout = read_varbytes(vds)
        inputsHash = vds.read_bytes(32)

        platformNodeID = b""
        platformP2PPort = 0
        platformHTTPPort = 0

        if version < 2:
            # v1: payloadSig is varbytes
            payloadSig = read_varbytes(vds)
        else:
            # v2+: may contain optional platform fields when mn_type == 1
            remaining = len(vds.input) - vds.read_cursor

            # If platform fields are present, remaining must be 24 + sig(90/96)
            if mn_type == 1 and remaining in (24 + 90, 24 + 96):
                platformNodeID = vds.read_bytes(20)
                # NOTE: Read as LE to match serialize() above
                platformP2PPort = vds.read_uint16()
                platformHTTPPort = vds.read_uint16()
                remaining = len(vds.input) - vds.read_cursor

            if remaining not in (90, 96):
                raise ValueError(f"Unexpected payloadSig size: {remaining} bytes")

            payloadSig = vds.read_bytes(remaining)

        ip_obj = ip_address(bytes(ip_bytes))
        ip_str = str(ip_obj.ipv4_mapped) if ip_obj.ipv4_mapped else str(ip_obj)

        return DashProUpServTx(
            version,
            proTxHash,
            ip_str,
            port,
            scriptOperatorPayout,
            inputsHash,
            payloadSig,
            mn_type,
            platformNodeID,
            platformP2PPort,
            platformHTTPPort,
        )

    def update_with_tx_data(self, tx):
        outpoints = [
            TxOutPoint(bfh(i.prevout.txid.hex())[::-1], i.prevout.out_idx)
            for i in tx.inputs()
        ]
        self.inputsHash = sha256d(b"".join(o.serialize() for o in outpoints))

    def update_before_sign(self, tx, wallet, password):
        protx_hash = bh2u(self.proTxHash[::-1])
        manager = wallet.protx_manager
        bls_privk_bytes = None

        for mn in manager.mns.values():
            if protx_hash == mn.protx_hash:
                bls_privk_bytes = bfh(mn.bls_privk)
                break

        if not bls_privk_bytes:
            raise ValueError("Operator's private key not found for the given proTxHash.")

        serialized_hash = sha256d(self.serialize(full=False))

        if self.version == 1:
            bls_privk = bls.PrivateKey.from_bytes(bls_privk_bytes)
            bls_sig = bls_privk.sign_prehashed(serialized_hash)
            bls_sig_bytes = bls_sig.serialize()
        elif self.version == 2:
            bls_privk = PrivateKey.from_bytes(bls_privk_bytes)
            bls_sig = BasicSchemeMPL.sign(bls_privk, serialized_hash)
            bls_sig_bytes = bls_sig.__bytes__()
        else:
            raise ValueError(f"Unsupported ProUpServTx version: {self.version}")

        self.payloadSig = bls_sig_bytes


class DashProUpRegTx(ProTxBase):
    '''Class representing DIP3 ProUpRegTx'''

    __slots__ = ('version proTxHash mode PubKeyOperator '
                 'KeyIdVoting scriptPayout inputsHash '
                 'payloadSig').split()

    def __str__(self):
        return (
            f"ProUpRegTx Version: {self.version}\n"
            f"proTxHash: {bh2u(self.proTxHash[::-1])}\n"
            f"mode: {self.mode}\n"
            f"PubKeyOperator: {bh2u(self.PubKeyOperator)}\n"
            f"KeyIdVoting: {bh2u(self.KeyIdVoting)}\n"
            f"scriptPayout: {bh2u(self.scriptPayout)}\n"
        )

    def serialize(self, full=True):
        assert len(self.proTxHash) == 32, \
            f'{len(self.proTxHash)} not 32'
        assert len(self.PubKeyOperator) == 48, \
            f'{len(self.PubKeyOperator)} not 48'
        assert len(self.KeyIdVoting) == 20, \
            f'{len(self.KeyIdVoting)} not 20'
        assert len(self.inputsHash) == 32, \
            f'{len(self.inputsHash)} not 32'
        payloadSig = to_varbytes(self.payloadSig) if full else b''
        return (
            struct.pack('<H', self.version) +           # version
            self.proTxHash +                            # proTxHash
            struct.pack('<H', self.mode) +              # mode
            self.PubKeyOperator +                       # PubKeyOperator
            self.KeyIdVoting +                          # KeyIdVoting
            to_varbytes(self.scriptPayout) +            # scriptPayout
            self.inputsHash +                           # inputsHash
            payloadSig                                  # payloadSig
        )

    @classmethod
    def read_vds(cls, vds):
        return DashProUpRegTx(
            vds.read_uint16(),                          # version
            vds.read_bytes(32),                         # proTxHash
            vds.read_uint16(),                          # mode
            vds.read_bytes(48),                         # PubKeyOperator
            vds.read_bytes(20),                         # KeyIdVoting
            read_varbytes(vds),                         # scriptPayout
            vds.read_bytes(32),                         # inputsHash
            read_varbytes(vds)                          # payloadSig
        )

    def update_with_tx_data(self, tx):
        outpoints = [TxOutPoint(bfh(i.prevout.txid.hex())[::-1],
                                i.prevout.out_idx)
                     for i in tx.inputs()]
        outpoints_ser = [o.serialize() for o in outpoints]
        self.inputsHash = sha256d(b''.join(outpoints_ser))

    def update_before_sign(self, tx, wallet, password):
        protx_hash = bh2u(self.proTxHash[::-1])
        owner_addr = None
        for alias, mn in wallet.protx_manager.mns.items():
            if mn.protx_hash == protx_hash:
                owner_addr = mn.owner_addr
        if not owner_addr:
            return
        payload_hash = sha256d(self.serialize(full=False))
        self.payloadSig = wallet.sign_digest(owner_addr, payload_hash,
                                             password)


class RevokeReasons(IntEnum):
    '''DashProUpRevTx revocation reasons'''
    NOT_SPECIFIED = 0
    TERMINATION_OF_SERVICE = 1
    COMPROMISED_KEYS = 2
    CHANGE_OF_KEYS = 3


def revoke_reason_str(reason):
    if reason == RevokeReasons.NOT_SPECIFIED:
        return _('Not Specified')
    elif reason == RevokeReasons.TERMINATION_OF_SERVICE:
        return _('Termination of Service')
    elif reason == RevokeReasons.COMPROMISED_KEYS:
        return _('Compromised Keys')
    elif reason == RevokeReasons.CHANGE_OF_KEYS:
        return _('Change of Keys')
    else:
        return 'Unknown reason'


class DashProUpRevTx(ProTxBase):
    '''Class representing DIP3 ProUpRevTx'''

    __slots__ = ('version proTxHash reason '
                 'inputsHash payloadSig').split()

    def __str__(self):
        return (
            f"ProUpRevTx Version: {self.version}\n"
            f"proTxHash: {bh2u(self.proTxHash[::-1])}\n"
            f"reason: {revoke_reason_str(self.reason)}\n"
        )

    def serialize(self, full=True):
        assert len(self.proTxHash) == 32, \
            f'{len(self.proTxHash)} not 32'
        assert len(self.inputsHash) == 32, \
            f'{len(self.inputsHash)} not 32'
        assert len(self.payloadSig) == 96, \
            f'{len(self.payloadSig)} not 96'
        payloadSig = self.payloadSig if full else b''
        return (
            struct.pack('<H', self.version) +           # version
            self.proTxHash +                            # proTxHash
            struct.pack('<H', self.reason) +            # reason
            self.inputsHash +                           # inputsHash
            payloadSig                                  # payloadSig
        )

    @classmethod
    def read_vds(cls, vds):
        return DashProUpRevTx(
            vds.read_uint16(),                          # version
            vds.read_bytes(32),                         # proTxHash
            vds.read_uint16(),                          # reason
            vds.read_bytes(32),                         # inputsHash
            vds.read_bytes(96)                          # payloadSig
        )

    def update_with_tx_data(self, tx):
        outpoints = [TxOutPoint(bfh(i.prevout.txid.hex())[::-1],
                                i.prevout.out_idx)
                     for i in tx.inputs()]
        outpoints_ser = [o.serialize() for o in outpoints]
        self.inputsHash = sha256d(b''.join(outpoints_ser))

    def update_before_sign(self, tx, wallet, password):
        protx_hash = bh2u(self.proTxHash[::-1])
        manager = wallet.protx_manager
        bls_privk_bytes = None
        for mn in manager.mns.values():
            if protx_hash == mn.protx_hash:
                bls_privk_bytes = bfh(mn.bls_privk)
                break
        if not bls_privk_bytes:
            return
        bls_privk = bls.PrivateKey.from_bytes(bls_privk_bytes)
        bls_sig = bls_privk.sign_prehashed(sha256d(self.serialize(full=False)))
        self.payloadSig = bls_sig.serialize()


def _fixed(data, size):
    if len(data) != size:
        raise DashTxError(f'Expected {size} bytes, got {len(data)}')
    return data


def _write_signatures(signatures):
    return b''.join(_fixed(sig, 65) for sig in signatures)


def _read_signatures(vds, count):
    return [vds.read_bytes(65) for _ in range(count)]


class PayoutShare(ProTxBase):
    __slots__ = ('scriptPayout', 'reward')

    @classmethod
    def read_vds(cls, vds):
        return cls(read_varbytes(vds), vds.read_uint16())

    def serialize(self):
        return to_varbytes(self.scriptPayout) + struct.pack('<H', self.reward)


class CollateralShare(ProTxBase):
    __slots__ = ('amount', 'scriptRefund', 'scriptReward', 'keyIDOwner')

    @classmethod
    def read_vds(cls, vds):
        return cls(vds.read_int64(), read_varbytes(vds), read_varbytes(vds),
                   vds.read_bytes(20))

    def serialize(self):
        return (struct.pack('<q', self.amount) + to_varbytes(self.scriptRefund)
                + to_varbytes(self.scriptReward) + _fixed(self.keyIDOwner, 20))


def _write_shares(entries):
    # Core uses uint8 counts here, not CompactSize.
    return struct.pack('B', len(entries)) + b''.join(e.serialize() for e in entries)


def _read_payouts(vds):
    return [PayoutShare.read_vds(vds) for _ in range(vds.read_uchar())]


class _ProviderPayload(ProTxBase):
    """Provider payloads supported for reading and displaying wallet history."""

    def __str__(self):
        return '\n'.join(f'{key}: {value}' for key, value in self._asdict().items())

    def update_before_sign(self, *args, **kwargs):
        raise DashTxError('Creating this provider transaction is not supported')


class DashProRegTxV3(_ProviderPayload):
    __slots__ = ('version type mode collateralOutpoint netInfo KeyIdOwner '
                 'PubKeyOperator KeyIdVoting operatorReward payouts shares '
                 'joinSigs earlyPeriodBlocks earlyPenalty inputsHash '
                 'platformNodeID payloadSig').split()

    @classmethod
    def read_vds(cls, vds):
        version, mn_type, mode = vds.read_uint16(), vds.read_uint16(), vds.read_uint16()
        collateral = read_outpoint(vds)
        net_info = read_net_info(vds)[0]
        owner, operator, voting = vds.read_bytes(20), vds.read_bytes(48), vds.read_bytes(20)
        reward = vds.read_uint16()
        payouts = _read_payouts(vds)
        shares = [CollateralShare.read_vds(vds) for _ in range(vds.read_uchar())]
        # Join signatures follow the entire share table without a second count.
        signatures = _read_signatures(vds, len(shares))
        return cls(version, mn_type, mode, collateral, net_info, owner, operator,
                   voting, reward, payouts, shares, signatures, vds.read_uint32(),
                   vds.read_int64(), vds.read_bytes(32),
                   vds.read_bytes(20) if mn_type == 1 else b'', read_varbytes(vds))

    def serialize(self, full=True):
        if len(self.joinSigs) != len(self.shares):
            raise DashTxError('Expected one join signature per collateral share')
        return (struct.pack('<HHH', self.version, self.type, self.mode)
                + self.collateralOutpoint.serialize() + self.netInfo
                + _fixed(self.KeyIdOwner, 20) + _fixed(self.PubKeyOperator, 48)
                + _fixed(self.KeyIdVoting, 20) + struct.pack('<H', self.operatorReward)
                + _write_shares(self.payouts) + _write_shares(self.shares)
                + _write_signatures(self.joinSigs)
                + struct.pack('<Iq', self.earlyPeriodBlocks, self.earlyPenalty)
                + _fixed(self.inputsHash, 32)
                + (_fixed(self.platformNodeID, 20) if self.type == 1 else b'')
                + (to_varbytes(self.payloadSig) if full else b''))


class DashProUpServTxV3(_ProviderPayload):
    __slots__ = ('version mn_type proTxHash netInfo scriptOperatorPayout '
                 'inputsHash platformNodeID payloadSig').split()

    @classmethod
    def read_vds(cls, vds):
        version, mn_type = vds.read_uint16(), vds.read_uint16()
        return cls(version, mn_type, vds.read_bytes(32), read_net_info(vds)[0],
                   read_varbytes(vds), vds.read_bytes(32),
                   vds.read_bytes(20) if mn_type == 1 else b'', vds.read_bytes(96))

    def serialize(self, full=True):
        return (struct.pack('<HH', self.version, self.mn_type)
                + _fixed(self.proTxHash, 32) + self.netInfo
                + to_varbytes(self.scriptOperatorPayout) + _fixed(self.inputsHash, 32)
                + (_fixed(self.platformNodeID, 20) if self.mn_type == 1 else b'')
                + (_fixed(self.payloadSig, 96) if full else b''))


class DashProUpRegTxV3(_ProviderPayload):
    __slots__ = ('version proTxHash mode PubKeyOperator KeyIdVoting payouts '
                 'inputsHash payloadSig').split()

    @classmethod
    def read_vds(cls, vds):
        return cls(vds.read_uint16(), vds.read_bytes(32), vds.read_uint16(),
                   vds.read_bytes(48), vds.read_bytes(20), _read_payouts(vds),
                   vds.read_bytes(32), read_varbytes(vds))

    def serialize(self, full=True):
        return (struct.pack('<H', self.version) + _fixed(self.proTxHash, 32)
                + struct.pack('<H', self.mode) + _fixed(self.PubKeyOperator, 48)
                + _fixed(self.KeyIdVoting, 20) + _write_shares(self.payouts)
                + _fixed(self.inputsHash, 32)
                + (to_varbytes(self.payloadSig) if full else b''))


class DashProDisTx(_ProviderPayload):
    __slots__ = ('version', 'proTxHash', 'actorIndex', 'signatures')

    @classmethod
    def read_vds(cls, vds):
        return cls(vds.read_uint16(), vds.read_bytes(32), vds.read_uint16(),
                   _read_signatures(vds, vds.read_uchar()))

    def serialize(self):
        return (struct.pack('<H', self.version) + _fixed(self.proTxHash, 32)
                + struct.pack('<HB', self.actorIndex, len(self.signatures))
                + _write_signatures(self.signatures))


class DashProUpShareTx(_ProviderPayload):
    __slots__ = ('version', 'proTxHash', 'shareIndex', 'scriptReward',
                 'inputsHash', 'payloadSig')

    @classmethod
    def read_vds(cls, vds):
        return cls(vds.read_uint16(), vds.read_bytes(32), vds.read_uint16(),
                   read_varbytes(vds), vds.read_bytes(32), read_varbytes(vds))

    def serialize(self, full=True):
        return (struct.pack('<H', self.version) + _fixed(self.proTxHash, 32)
                + struct.pack('<H', self.shareIndex) + to_varbytes(self.scriptReward)
                + _fixed(self.inputsHash, 32)
                + (to_varbytes(self.payloadSig) if full else b''))


class DashProUpSharedRegTx(_ProviderPayload):
    __slots__ = ('version proTxHash PubKeyOperator KeyIdVoting inputsHash '
                 'signatures').split()

    @classmethod
    def read_vds(cls, vds):
        return cls(vds.read_uint16(), vds.read_bytes(32), vds.read_bytes(48),
                   vds.read_bytes(20), vds.read_bytes(32),
                   _read_signatures(vds, vds.read_uchar()))

    def serialize(self, full=True):
        return (struct.pack('<H', self.version) + _fixed(self.proTxHash, 32)
                + _fixed(self.PubKeyOperator, 48) + _fixed(self.KeyIdVoting, 20)
                + _fixed(self.inputsHash, 32)
                + (struct.pack('B', len(self.signatures))
                   + _write_signatures(self.signatures) if full else b''))


class DashCbTx(ProTxBase):
    '''Class representing DIP4 coinbase special tx'''

    __slots__ = ('version height merkleRootMNList merkleRootQuorums bestCLHeightDiff bestCLSignature assetLockedAmount merkleRootAssetUnlocks').split()

    def _asdict(self):
        data = super()._asdict()
        if self.version < 4:
            del data['merkleRootAssetUnlocks']
        return data

    def __str__(self):
        res = (
            f"CbTx Version: {self.version}\n"
            f"height: {self.height}\n"
            f"merkleRootMNList: {bh2u(self.merkleRootMNList[::-1])}\n"
        )

        if self.version > 1:
            res += f"merkleRootQuorums: {bh2u(self.merkleRootQuorums[::-1])}\n"

        if self.version > 2:
            res += f"bestCLHeightDiff: {self.bestCLHeightDiff}\n"
            res += f"bestCLSignature: {bh2u(self.bestCLSignature[::-1])}\n"
            res += f"assetLockedAmount: {self.assetLockedAmount}\n"

        if self.version >= 4:
            res += f"merkleRootAssetUnlocks: {bh2u(self.merkleRootAssetUnlocks[::-1])}\n"
        return res

    def serialize(self):
        assert len(self.merkleRootMNList) == 32, \
            f'{len(self.merkleRootMNList)} not 32'
        res = (
            struct.pack('<H', self.version) +           # version
            struct.pack('<I', self.height) +            # height
            self.merkleRootMNList                       # merkleRootMNList
        )
        if self.version > 1:
            assert len(self.merkleRootQuorums) == 32, \
                f'{len(self.merkleRootQuorums)} not 32'
            res += self.merkleRootQuorums               # merkleRootMNList
        if self.version > 2:
            res += to_compact_size(self.bestCLHeightDiff)   # bestCLHeightDiff
            assert len(self.bestCLSignature) == 96, \
                f'{len(self.bestCLSignature)} not 96'
            res += self.bestCLSignature                 # bestCLSignature
            res += struct.pack('<q', self.assetLockedAmount)  # assetLockedAmount
        if self.version >= 4:
            if len(self.merkleRootAssetUnlocks) != 32:
                raise DashTxError('Invalid asset unlock Merkle root')
            res += self.merkleRootAssetUnlocks
        return res

    @classmethod
    def read_vds(cls, vds):
        version = vds.read_uint16()
        height = vds.read_uint32()
        merkleRootMNList = vds.read_bytes(32)
        merkleRootQuorums = b''
        bestCLHeightDiff = 0
        bestCLSignature = ""
        assetLockedAmount = 0
        if version > 1:
            merkleRootQuorums = vds.read_bytes(32)
        if version > 2:
            bestCLHeightDiff = vds.read_compact_size()
            bestCLSignature = vds.read_bytes(96)
            assetLockedAmount = vds.read_uint64()
        merkleRootAssetUnlocks = vds.read_bytes(32) if version >= 4 else b''
        return DashCbTx(version, height, merkleRootMNList, merkleRootQuorums,
                        bestCLHeightDiff, bestCLSignature, assetLockedAmount,
                        merkleRootAssetUnlocks)


class AssetLockTx(ProTxBase):
    '''Class representing AssetLock transaction (type 8)'''

    __slots__ = ('version', 'count', 'creditOutputs')

    def __init__(self, version, count, creditOutputs):
        self.version = version            # version (uint8_t)
        self.count = count                # CompactSize
        self.creditOutputs = creditOutputs  # List of tx outpoint (value, scriptPubKey)

    def __str__(self):
        outputs_str = '\n'.join(
            f"  - Value: {value}\n    ScriptPubKey: {bh2u(script)}"
            for value, script in self.creditOutputs
        )

        return (
            "AssetLockTx\n"
            f"Version: {self.version}\n"
            f"Count: {self.count}\n"
            "Credit Outputs:\n"
            f"{outputs_str}\n"
        )

    def serialize(self):
        res = b''
        res += struct.pack('<B', self.version)     # version (uint8_t)
        if self.count != len(self.creditOutputs):
            raise DashTxError('Asset lock credit output count mismatch')
        res += to_compact_size(self.count)
        for value, scriptPubKey in self.creditOutputs:
            res += struct.pack('<q', value)        # credit outputs value  (int64)
            res += to_varbytes(scriptPubKey)     # scriptPubKey (as varbytes)
        return res

    @classmethod
    def read_vds(cls, vds):
        version = vds.read_uchar()                   # version (uint8_t)
        count = vds.read_compact_size()
        creditOutputs = []
        for _ in range(count):
            value = vds.read_int64()                 # credit outputs value (int64)
            scriptPubKey = read_varbytes(vds)        # scriptPubKey as varbytes
            creditOutputs.append((value, scriptPubKey))
        return cls(version, count, creditOutputs)

class AssetUnlockTx(ProTxBase):
    '''Class representing AssetUnlock transaction (type 9)'''

    __slots__ = ('version', 'index', 'fee', 'signHeight', 'quorumHash', 'quorumSig')

    def __init__(self, version, index, fee, signHeight, quorumHash, quorumSig):
        self.version = version              # version (uint8_t)
        self.index = index                  # index (uint64)
        self.fee = fee                      # fee (uint32)
        self.signHeight = signHeight        # sign height (uint32)
        self.quorumHash = quorumHash        # quorumHash (bytes(32))
        self.quorumSig = quorumSig          # quorumSig (bytes(96))

    def __str__(self):
        return (
            "AssetUnlockTx\n"
            f"Version: {self.version}\n"
            f"Index: {self.index}\n"
            f"Fee: {self.fee}\n"
            f"Sign Height: {self.signHeight}\n"
            f"Quorum Hash: {bh2u(self.quorumHash[::-1])}\n"
            f"Quorum Signature: {bh2u(self.quorumSig)}\n"
        )

    def serialize(self):
        res = b''
        res += struct.pack('<B', self.version)     # version (uint8_t)
        res += struct.pack('<Q', self.index)       # index (uint64)
        res += struct.pack('<I', self.fee)         # fee (uint32)
        res += struct.pack('<I', self.signHeight)  # signHeight (uint32)
        res += self.quorumHash                     # quorumHash (32 bytes)
        res += self.quorumSig                      # quorumSig (96 bytes)
        return res

    @classmethod
    def read_vds(cls, vds):
        version = vds.read_uchar()                    # version (uint8_t)
        index = vds.read_uint64()                    # index (uint64)
        fee = vds.read_uint32()                      # fee (uint32)
        signHeight = vds.read_uint32()               # signHeight (uint32)
        quorumHash = vds.read_bytes(32)              # quorumHash (bytes(32))
        quorumSig = vds.read_bytes(96)               # quorumSig (bytes(96))
        return cls(version, index, fee, signHeight, quorumHash, quorumSig)


# Supported Spec Tx types and corresponding handlers mapping
STANDARD_TX = 0
SPEC_PRO_REG_TX = 1
SPEC_PRO_UP_SERV_TX = 2
SPEC_PRO_UP_REG_TX = 3
SPEC_PRO_UP_REV_TX = 4
SPEC_CB_TX = 5
SPEC_ASSETLOCK_TX = 8
SPEC_ASSETUNLOCK_TX = 9
SPEC_PRO_DIS_TX = 10
SPEC_PRO_UP_SHARE_TX = 11
SPEC_PRO_UP_SHARED_REG_TX = 12


SPEC_TX_HANDLERS = {
    SPEC_PRO_REG_TX: DashProRegTx,
    SPEC_PRO_UP_SERV_TX: DashProUpServTx,
    SPEC_PRO_UP_REG_TX: DashProUpRegTx,
    SPEC_PRO_UP_REV_TX: DashProUpRevTx,
    SPEC_CB_TX: DashCbTx,
    SPEC_ASSETLOCK_TX: AssetLockTx,
    SPEC_ASSETUNLOCK_TX: AssetUnlockTx,
    SPEC_PRO_DIS_TX: DashProDisTx,
    SPEC_PRO_UP_SHARE_TX: DashProUpShareTx,
    SPEC_PRO_UP_SHARED_REG_TX: DashProUpSharedRegTx,
}


# Use DIP2 tx_type to output PrivateSend type in wallet history
class PSTxTypes(IntEnum):
    '''PS Tx types'''
    NEW_DENOMS = 65536
    NEW_COLLATERAL = 65537
    DENOMINATE = 65538
    PAY_COLLATERAL = 65539
    PRIVATESEND = 65540
    PS_MIXING_TXS = 65541
    SPEND_PS_COINS = 65542
    OTHER_PS_COINS = 65543


SPEC_TX_NAMES = {
    STANDARD_TX: 'Standard',
    SPEC_PRO_REG_TX: 'ProRegTx',
    SPEC_PRO_UP_SERV_TX: 'ProUpServTx',
    SPEC_PRO_UP_REG_TX: 'ProUpRegTx',
    SPEC_PRO_UP_REV_TX: 'ProUpRevTx',
    SPEC_CB_TX: 'CbTx',
    SPEC_ASSETLOCK_TX: 'AssetLockTx',
    SPEC_ASSETUNLOCK_TX: 'AssetUnlockTx',
    SPEC_PRO_DIS_TX: 'ProDisTx',
    SPEC_PRO_UP_SHARE_TX: 'ProUpShareTx',
    SPEC_PRO_UP_SHARED_REG_TX: 'ProUpSharedRegTx',

    # as tx_type is uint16, can make PrivateSend types >= 65536
    PSTxTypes.NEW_DENOMS: 'PS New Denoms',
    PSTxTypes.NEW_COLLATERAL: 'PS New Collateral',
    PSTxTypes.DENOMINATE: 'PS Denominate',
    PSTxTypes.PAY_COLLATERAL: 'PS Pay Collateral',
    PSTxTypes.PRIVATESEND: 'PrivateSend',
    PSTxTypes.PS_MIXING_TXS: 'PS Mixing Txs ...',
    PSTxTypes.SPEND_PS_COINS: 'Spend PS Coins',
    PSTxTypes.OTHER_PS_COINS: 'Other PS Coins',
}


# Revocations keep the same layout in version 3.
_PROVIDER_V3 = {
    SPEC_PRO_REG_TX: DashProRegTxV3,
    SPEC_PRO_UP_SERV_TX: DashProUpServTxV3,
    SPEC_PRO_UP_REG_TX: DashProUpRegTxV3,
    SPEC_PRO_UP_REV_TX: DashProUpRevTx,
}


def _payload_class(tx_type, version):
    if tx_type in _PROVIDER_V3:
        if version == 3:
            return _PROVIDER_V3[tx_type]
        if version not in (1, 2):
            raise DashTxError(f'Unsupported provider payload version {version}')
    if tx_type in (SPEC_PRO_DIS_TX, SPEC_PRO_UP_SHARE_TX, SPEC_PRO_UP_SHARED_REG_TX):
        if version != 1:
            raise DashTxError(f'Unsupported shared masternode payload version {version}')
    return SPEC_TX_HANDLERS.get(tx_type)


def _decode_payload(tx_type, raw):
    from .transaction import BCDataStream

    # Limit the decoder to the declared payload even inside a larger P2P message.
    vds = BCDataStream()
    vds.clear_and_set_bytes(raw)
    handler = _payload_class(tx_type, int.from_bytes(raw[:2], 'little'))
    if handler is None:
        raise DashTxError(f'Unknown tx type {tx_type}')
    payload = handler.read_vds(vds)
    if vds.can_read_more():
        raise DashTxError(f'Trailing bytes in type {tx_type} payload')
    return payload


def read_extra_payload(vds, tx_type):
    return _decode_payload(tx_type, read_varbytes(vds)) if tx_type else b''


def serialize_extra_payload(tx):
    tx_type = tx.tx_type
    if not tx_type:
        raise DashTxError('No special tx type set to serialize')

    extra = tx.extra_payload
    spec_tx_class = _payload_class(tx_type, getattr(extra, 'version', None))
    if not spec_tx_class:
        assert isinstance(extra, (bytes, bytearray))
        return extra

    if not isinstance(extra, spec_tx_class):
        raise DashTxError('Dash tx_type not conform with extra'
                          ' payload class: %s, %s' % (tx_type, extra))
    return extra.serialize()
