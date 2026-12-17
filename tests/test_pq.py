from unittest import mock

from electrum import bitcoin, constants, keystore, pq, segwit_addr
from electrum.address_synchronizer import TX_HEIGHT_UNCONFIRMED
from electrum.fee_policy import FixedFeePolicy
from electrum.simple_config import SimpleConfig
from electrum.transaction import (PartialTxOutput, Transaction, check_scriptpubkey_template_and_dust,
                                  get_address_from_output_script)

from . import ElectrumTestCase
from .test_wallet_vertical import WalletIntegrityHelper


# made by the PQ node: bitcoinoild -regtest -pqheight=110, `getnewaddress "" p2mr` at height 115
REGTEST_P2MR = "rbtco1zm0krt4026q74yc4n5hel6akclkdw9f8tcjnxh7jkvl6pu29qwwjss0xjjp"
P2MR_PROGRAM = bytes.fromhex("dbec35d5ead03d5262b3a5f3fd76d8fd9ae2a4ebc4a66bfa5667f41e28a073a5")
P2MR_SPK = bytes.fromhex("5220") + P2MR_PROGRAM


class TestP2MRAddress(ElectrumTestCase):

    def test_mainnet(self):
        addr = segwit_addr.encode_segwit_address("btco", 2, P2MR_PROGRAM)
        self.assertTrue(addr.startswith("btco1z"))
        self.assertEqual(64, len(addr))
        self.assertTrue(bitcoin.is_address(addr))
        self.assertTrue(pq.is_p2mr_address(addr))
        self.assertEqual(P2MR_SPK, bitcoin.address_to_script(addr))
        self.assertEqual(addr, get_address_from_output_script(P2MR_SPK))
        self.assertTrue(pq.is_p2mr_script(P2MR_SPK))
        # the regtest address is not valid on mainnet
        self.assertFalse(bitcoin.is_address(REGTEST_P2MR))
        self.assertFalse(pq.is_p2mr_address(REGTEST_P2MR))

    def test_regtest_and_testnet_from_node(self):
        self.assertEqual(65, len(REGTEST_P2MR))
        net = constants.BitcoinRegtest
        self.assertTrue(bitcoin.is_address(REGTEST_P2MR, net=net))
        self.assertTrue(pq.is_p2mr_address(REGTEST_P2MR, net=net))
        self.assertEqual(P2MR_SPK, bitcoin.address_to_script(REGTEST_P2MR, net=net))
        self.assertEqual(REGTEST_P2MR, get_address_from_output_script(P2MR_SPK, net=net))
        tnet = constants.BitcoinTestnet
        taddr = segwit_addr.encode_segwit_address(tnet.SEGWIT_HRP, 2, P2MR_PROGRAM)
        self.assertTrue(taddr.startswith("tbtco1z"))
        self.assertEqual(P2MR_SPK, bitcoin.address_to_script(taddr, net=tnet))

    def test_not_p2mr(self):
        # witness v2 with a 20-byte program, taproot, and v2 in bech32 (not bech32m)
        self.assertFalse(pq.is_p2mr_address(segwit_addr.encode_segwit_address("btco", 2, b"\x11" * 20)))
        self.assertFalse(pq.is_p2mr_address(segwit_addr.encode_segwit_address("btco", 1, P2MR_PROGRAM)))
        bad = segwit_addr.bech32_encode(segwit_addr.Encoding.BECH32, "btco", [2] + segwit_addr.convertbits(P2MR_PROGRAM, 8, 5))
        self.assertFalse(bitcoin.is_address(bad))
        self.assertFalse(pq.is_p2mr_script(bytes.fromhex("5120") + P2MR_PROGRAM))
        self.assertFalse(pq.is_p2mr_script(bytes.fromhex("5214") + b"\x11" * 20))

    def test_dust(self):
        check_scriptpubkey_template_and_dust(P2MR_SPK, 6198)
        with self.assertRaises(Exception):
            check_scriptpubkey_template_and_dust(P2MR_SPK, 6197)


class PQHeightsMixin:
    H = 1000

    def set_heights(self, h=H, a=H + 2016, b=H + 13440):
        net = constants.net
        old = (net.PQ_HEIGHT, net.PQ_PHASE_A_HEIGHT, net.PQ_EC_OFF_HEIGHT)
        net.PQ_HEIGHT, net.PQ_PHASE_A_HEIGHT, net.PQ_EC_OFF_HEIGHT = h, a, b
        def restore():
            net.PQ_HEIGHT, net.PQ_PHASE_A_HEIGHT, net.PQ_EC_OFF_HEIGHT = old
        self.addCleanup(restore)


class TestPQStage(PQHeightsMixin, ElectrumTestCase):

    def p2mr(self, value):
        return PartialTxOutput(scriptpubkey=P2MR_SPK, value=value)

    def classical(self, value, is_change=False):
        o = PartialTxOutput(scriptpubkey=bytes.fromhex("0014") + b"\x22" * 20, value=value)
        o.is_change = is_change
        return o

    def test_mainnet_heights(self):
        self.assertEqual((165000, 167016, 178440),
                         (constants.BitcoinMainnet.PQ_HEIGHT, constants.BitcoinMainnet.PQ_PHASE_A_HEIGHT,
                          constants.BitcoinMainnet.PQ_EC_OFF_HEIGHT))
        self.assertEqual((180, 190, 295),
                         (constants.BitcoinTestnet.PQ_HEIGHT, constants.BitcoinTestnet.PQ_PHASE_A_HEIGHT,
                          constants.BitcoinTestnet.PQ_EC_OFF_HEIGHT))

    def test_unscheduled(self):
        self.set_heights(None, None, None)
        self.assertEqual(pq.PQStage.UNSCHEDULED, pq.get_stage(10**6))
        pq.check_outputs([self.classical(10**6, is_change=True)], tip_height=10**6)
        with self.assertRaisesRegex(pq.PQStageError, "No activation height"):
            pq.check_outputs([self.p2mr(10**6)], tip_height=10**6)

    def test_stages(self):
        self.set_heights()
        H = self.H
        # the stage is that of the next block
        self.assertEqual(pq.PQStage.BEFORE, pq.get_stage(H - 2))
        self.assertEqual(pq.PQStage.ACTIVE, pq.get_stage(H - 1))
        self.assertEqual(pq.PQStage.ACTIVE, pq.get_stage(H + 2014))
        self.assertEqual(pq.PQStage.PHASE_A, pq.get_stage(H + 2015))
        self.assertEqual(pq.PQStage.EC_OFF, pq.get_stage(H + 13439))
        # default delays when only PQ_HEIGHT is set
        self.set_heights(H, None, None)
        self.assertEqual((H, H + 2016, H + 13440), pq.stage_heights())

    def test_rules(self):
        self.set_heights()
        H = self.H
        with self.assertRaisesRegex(pq.PQStageError, "activates at block 1000"):
            pq.check_outputs([self.p2mr(10**6)], tip_height=H - 2)
        # active: P2MR allowed above dust, classical change allowed
        pq.check_outputs([self.p2mr(6198), self.classical(10**6, is_change=True)], tip_height=H - 1)
        pq.check_outputs([self.p2mr('!')], tip_height=H - 1)
        with self.assertRaisesRegex(pq.PQStageError, "dust"):
            pq.check_outputs([self.p2mr(6197)], tip_height=H - 1)
        # Phase A
        a = H + 2015
        pq.check_outputs([self.p2mr(10**6), PartialTxOutput(scriptpubkey=b"\x6a\x01\x00", value=0)], tip_height=a)
        with self.assertRaisesRegex(pq.PQStageError, "change must also go"):
            pq.check_outputs([self.p2mr(10**6), self.classical(10**6, is_change=True)], tip_height=a)
        with self.assertRaisesRegex(pq.PQStageError, "classical address"):
            pq.check_outputs([self.classical(10**6)], tip_height=a)
        # EC off
        with self.assertRaisesRegex(pq.PQStageError, "frozen"):
            pq.check_outputs([self.p2mr(10**6)], tip_height=H + 13439)
        self.assertIn("frozen", pq.status_text(H + 13439))


class TestPQWallet(PQHeightsMixin, ElectrumTestCase):
    TESTNET = True

    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.config = SimpleConfig({'electrum_path': self.electrum_path})
        ks = keystore.from_seed('bitter grass shiver impose acquire brush forget axis eager alone wine silver',
                                passphrase='', for_multisig=False)
        self.wallet = WalletIntegrityHelper.create_standard_wallet(ks, gap_limit=2, config=self.config)
        # 1,000,000 sat to a p2wpkh address of the wallet
        funding_tx = Transaction('01000000014576dacce264c24d81887642b726f5d64aa7825b21b350c7b75a57f337da6845010000006b483045022100a3f8b6155c71a98ad9986edd6161b20d24fad99b6463c23b463856c0ee54826d02200f606017fd987696ebbe5200daedde922eee264325a184d5bbda965ba5160821012102e5c473c051dae31043c335266d0ef89c1daab2f34d885cc7706b267f3269c609ffffffff0240420f00000000001600148a28bddb7f61864bdcf58b2ad13d5aeb3abc3c42a2ddb90e000000001976a914c384950342cb6f8df55175b48586838b03130fad88ac00000000')
        self.wallet.adb.receive_tx_callback(funding_tx, tx_height=TX_HEIGHT_UNCONFIRMED)
        self.addr = segwit_addr.encode_segwit_address(constants.net.SEGWIT_HRP, 2, P2MR_PROGRAM)
        self.set_heights()

    def make_tx(self, value, tip):
        outputs = [PartialTxOutput.from_address_and_value(self.addr, value)]
        with mock.patch.object(self.wallet, 'get_pq_tip_height', return_value=tip):
            return self.wallet.make_unsigned_transaction(outputs=outputs, fee_policy=FixedFeePolicy(5000))

    async def test_payment_with_change(self):
        tx = self.make_tx(250000, self.H)  # active: classical change is fine
        self.assertTrue(tx.has_change())
        with self.assertRaisesRegex(pq.PQStageError, "change must also go"):
            self.make_tx(250000, self.H + 2015)
        with self.assertRaisesRegex(pq.PQStageError, "activates"):
            self.make_tx(250000, self.H - 2)

    async def test_send_max_has_no_change(self):
        for tip in (self.H, self.H + 2015):
            tx = self.make_tx('!', tip)
            self.assertFalse(tx.has_change())
            self.assertEqual(1, len(tx.outputs()))
            self.assertEqual(P2MR_SPK, tx.outputs()[0].scriptpubkey)
            self.assertEqual(10**6 - 5000, tx.outputs()[0].value)
        with self.assertRaisesRegex(pq.PQStageError, "frozen"):
            self.make_tx('!', self.H + 13439)
