# BitcoinOil post-quantum upgrade (BTCOIL-PQ-001).
#
# The node adds a post-quantum output type, P2MR (BIP 360): witness v2, 32-byte program,
# bech32m addresses `btco1z...`. Spending one needs an SLH-DSA-SHA2-128s signature, which
# Electrum cannot make: it can pay to P2MR addresses, not hold coins in them.
#
# Stages, counted for the block that would include the transaction (tip + 1):
#   PQ_HEIGHT          P2MR active. Before it a witness v2 output is spendable by anyone,
#                      and nodes do not relay payments to one.
#   PQ_PHASE_A_HEIGHT  every new output must be P2MR, change included.
#   PQ_EC_OFF_HEIGHT   secp256k1 signatures are invalid: classical coins are frozen.
# See https://github.com/Pan0ramix/bitcoinoil/blob/btco/pq-fork/doc/post-quantum.md

import enum
from typing import Iterable, Optional, Tuple, TYPE_CHECKING

from . import constants, segwit_addr
from .bitcoin import DUST_LIMIT_P2MR
from .i18n import _
from .util import format_satoshis

if TYPE_CHECKING:
    from .transaction import PartialTxOutput, PartialTransaction


DOC_URL = "https://github.com/Pan0ramix/bitcoinoil/blob/btco/pq-fork/doc/post-quantum.md"
P2MR_WITVER = 2
SLHDSA_SIG_SIZE = 7856
PHASE_A_DELAY = 2016
EC_OFF_DELAY = 6720


class PQStage(enum.IntEnum):
    UNSCHEDULED = 0  # no activation height set yet
    BEFORE = 1       # height set, not reached
    ACTIVE = 2       # P2MR active, classical outputs still allowed
    PHASE_A = 3      # every new output must be P2MR
    EC_OFF = 4       # classical coins frozen


class PQStageError(Exception):
    """The transaction would be invalid or unrelayable at the current stage of the upgrade."""


def is_p2mr_script(spk: Optional[bytes]) -> bool:
    return spk is not None and len(spk) == 34 and spk[0] == 0x52 and spk[1] == 0x20


def is_p2mr_address(addr: str, *, net=None) -> bool:
    if net is None: net = constants.net
    try:
        witver, witprog = segwit_addr.decode_segwit_address(net.SEGWIT_HRP, addr)
    except Exception:
        return False
    return witver == P2MR_WITVER and witprog is not None and len(witprog) == 32


def stage_heights(net=None) -> Tuple[Optional[int], Optional[int], Optional[int]]:
    if net is None: net = constants.net
    h = net.PQ_HEIGHT
    if h is None:
        return None, None, None
    a = net.PQ_PHASE_A_HEIGHT if net.PQ_PHASE_A_HEIGHT is not None else h + PHASE_A_DELAY
    b = net.PQ_EC_OFF_HEIGHT if net.PQ_EC_OFF_HEIGHT is not None else h + EC_OFF_DELAY
    return h, a, b


def get_stage(tip_height: int, *, net=None) -> PQStage:
    """Stage of the next block, given the server's tip."""
    h, a, b = stage_heights(net)
    if h is None:
        return PQStage.UNSCHEDULED
    nxt = tip_height + 1
    if nxt >= b:
        return PQStage.EC_OFF
    if nxt >= a:
        return PQStage.PHASE_A
    if nxt >= h:
        return PQStage.ACTIVE
    return PQStage.BEFORE


def _is_op_return(spk: bytes) -> bool:
    return bool(spk) and spk[0] == 0x6a


def check_outputs(
        outputs: Iterable['PartialTxOutput'],
        *,
        tip_height: int,
        has_inputs: bool = True,
        net=None,
) -> None:
    """Raises PQStageError if the outputs break a rule of the next block.
    Outputs flagged `is_change` are classical addresses of this wallet."""
    stage = get_stage(tip_height, net=net)
    h, a, b = stage_heights(net)
    if stage == PQStage.EC_OFF and has_inputs:
        raise PQStageError(frozen_message(b))
    for o in outputs:
        spk = o.scriptpubkey
        if is_p2mr_script(spk):
            if stage < PQStage.ACTIVE:
                if h is None:
                    when = _('No activation height is set yet.')
                else:
                    when = _('It activates at block {}.').format(h)
                raise PQStageError(
                    _('Payments to post-quantum (P2MR) addresses are not possible before the upgrade is active: '
                      'until then anyone could spend them, and nodes do not relay them.') + ' ' + when)
            if isinstance(o.value, int) and o.value < DUST_LIMIT_P2MR:
                raise PQStageError(
                    _('The amount to a post-quantum (P2MR) address must be at least {} sat (dust limit).')
                    .format(format_satoshis(DUST_LIMIT_P2MR)))
        elif stage >= PQStage.PHASE_A and not _is_op_return(spk):
            if getattr(o, 'is_change', False):
                raise PQStageError(
                    _('Since block {}, change must also go to a post-quantum address, '
                      'and Electrum cannot hold post-quantum coins.').format(a) + ' '
                    + _('Send all your coins to one btco1z… address with "Max" (no change), '
                        'or select coins that add up to the amount.'))
            raise PQStageError(
                _('Since block {}, every new output must pay to a post-quantum (btco1z…) address. '
                  '{} is a classical address.').format(a, o.address or spk.hex()))


def check_transaction(tx: 'PartialTransaction', *, tip_height: int, net=None) -> None:
    check_outputs(tx.outputs(), tip_height=tip_height, has_inputs=bool(tx.inputs()), net=net)


def frozen_message(ec_off_height: int) -> str:
    return (_('Classical coins are frozen since block {}: they cannot be spent, '
              'and no recovery is promised.').format(ec_off_height))


def migration_warning() -> str:
    return _('Electrum cannot hold post-quantum coins. Create a post-quantum (btco1z…) address in '
             'BitcoinOil Core (Qt), then send all your coins to it from here.')


def status_text(tip_height: int, *, net=None) -> str:
    """One-line notice for the banner, plain text."""
    stage = get_stage(tip_height, net=net)
    h, a, b = stage_heights(net)
    if stage == PQStage.UNSCHEDULED:
        return _('Post-quantum upgrade: no activation height is set yet. '
                 'Before the switch-off, classical coins must be moved to a post-quantum address.')
    if stage == PQStage.BEFORE:
        return _('Post-quantum upgrade at block {} ({} blocks left). Classical coins freeze at block {}.').format(
            h, h - (tip_height + 1), b)
    if stage == PQStage.ACTIVE:
        return _('Post-quantum upgrade active. Move your coins to a btco1z… address: '
                 'from block {} change must be post-quantum, and classical coins freeze at block {} ({} blocks left).').format(
            a, b, b - (tip_height + 1))
    if stage == PQStage.PHASE_A:
        return _('Post-quantum Phase A: only sending everything to a btco1z… address works. '
                 'Classical coins freeze at block {} ({} blocks left).').format(b, b - (tip_height + 1))
    return frozen_message(b)
