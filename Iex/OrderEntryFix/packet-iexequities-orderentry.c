/* packet-iexequities-orderentry.c
 * IEX Order Entry Fix Wireshark Dissector
 *
 * Protocol:
 *   Organization: Investors Exchange
 *   Version: 3.12
 *   Publication: Friday, November 6, 2026
 *   Specification: IEX FIX Specification v3.12.pdf
 *
 * Dissector:
 *   Authors: Omi Developers
 *
 * This dissector code is contributed by The Open Markets Initiative under
 * the license noted below.
 *   https://openmarketsinitiative.com
 *
 * Copyright (c) 2026 Scaled Sources LLC.
 *   https://www.scaledsources.com
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <wireshark.h>

#include <epan/packet.h>
#include <epan/expert.h>
#include <epan/prefs.h>
#include <epan/conversation.h>
#include <epan/proto_data.h>
#include <epan/tfs.h>
#include <epan/dissectors/packet-tcp.h>
#include <wsutil/array.h>

void proto_register_iexequities_orderentry(void);
void proto_reg_handoff_iexequities_orderentry(void);

static dissector_handle_t iexequities_orderentry_handle;

static int proto_iexequities_orderentry;

/* Tags */
#define TAG_ACCOUNT                            1
#define TAG_AVGPRICE                           6
#define TAG_BEGINSEQNO                         7
#define TAG_BEGINSTRING                        8
#define TAG_BODYLENGTH                         9
#define TAG_CHECKSUM                           10
#define TAG_CLORDID                            11
#define TAG_CUMQTY                             14
#define TAG_ENDSEQNO                           16
#define TAG_EXECID                             17
#define TAG_EXECINST                           18
#define TAG_EXECREFID                          19
#define TAG_EXECTRANSTYPE                      20
#define TAG_HANDLINST                          21
#define TAG_LASTMKT                            30
#define TAG_LASTPX                             31
#define TAG_LASTSHARES                         32
#define TAG_MSGSEQNUM                          34
#define TAG_MSGTYPE                            35
#define TAG_NEWSEQNO                           36
#define TAG_ORDERID                            37
#define TAG_ORDERQTY                           38
#define TAG_ORDSTATUS                          39
#define TAG_ORDTYPE                            40
#define TAG_ORIGCLORDID                        41
#define TAG_ORIGTIME                           42
#define TAG_POSSDUPFLAG                        43
#define TAG_PRICE                              44
#define TAG_REFSEQNUM                          45
#define TAG_ORDERCAPACITY                      47
#define TAG_SENDERCOMPID                       49
#define TAG_SENDINGTIME                        52
#define TAG_SIDE                               54
#define TAG_SYMBOL                             55
#define TAG_TARGETCOMPID                       56
#define TAG_TEXT                               58
#define TAG_TIMEINFORCE                        59
#define TAG_TRANSACTTIME                       60
#define TAG_SYMBOLSFX                          65
#define TAG_POSSRESEND                         97
#define TAG_CXLREJREASON                       102
#define TAG_ORDREJREASON                       103
#define TAG_HEARTBTINT                         108
#define TAG_CLIENTID                           109
#define TAG_MINQTY                             110
#define TAG_MAXFLOOR                           111
#define TAG_TESTREQID                          112
#define TAG_LOCATEREQD                         114
#define TAG_ONBEHALFOFCOMPID                   115
#define TAG_ORIGSENDINGTIME                    122
#define TAG_GAPFILLFLAG                        123
#define TAG_EXPIRETIME                         126
#define TAG_DELIVERTOCOMPID                    128
#define TAG_EXECTYPE                           150
#define TAG_LEAVESQTY                          151
#define TAG_SECONDARYORDERID                   198
#define TAG_PEGDIFFERENCE                      211
#define TAG_REFMSGTYPE                         372
#define TAG_SESSIONREJECTREASON                373
#define TAG_CONTRABROKER                       375
#define TAG_EXECRESTATEMENTREASON              378
#define TAG_BUSINESSREJECTREASON               380
#define TAG_NOCONTRABROKERS                    382
#define TAG_CXLREJRESPONSETO                   434
#define TAG_LASTLIQUIDITYIND                   851
#define TAG_TRDMATCHID                         880
#define TAG_ANTIINTERNALIZATIONQUALIFIERSAIQID 7928
#define TAG_DISPLAYRANGE                       8020
#define TAG_INVESTORID                         8484
#define TAG_DISPLAYINST                        9140
#define TAG_ROUTINGINST                        9303
#define TAG_EXTENDEDEXECINST                   9416
#define TAG_MINQTYINSTRUCTION                  9500
#define TAG_EFFECTIVELIMITPRICE                9690
#define TAG_DISPLAYPRICE                       9692
#define TAG_TRADELIQUIDITYINDICATOR            9730
#define TAG_FEECODE                            9882
#define TAG_CANCELINSTEADOFSLIDE               20003
#define TAG_CXLPXBACK                          20050
#define TAG_RESTATEONENTRY                     20051
#define TAG_SIGVERSION                         20067
#define TAG_STPREASON                          21004
#define TAG_MEORDERID                          29421

/* Message types */
#define MSGTYPE_LOGON                     'A'
#define MSGTYPE_HEARTBEAT                 '0'
#define MSGTYPE_TESTREQUEST               '1'
#define MSGTYPE_RESENDREQUEST             '2'
#define MSGTYPE_REJECT                    '3'
#define MSGTYPE_SEQUENCERESET             '4'
#define MSGTYPE_LOGOUT                    '5'
#define MSGTYPE_NEWORDERSINGLE            'D'
#define MSGTYPE_ORDERCANCELREQUEST        'F'
#define MSGTYPE_ORDERCANCELREPLACEREQUEST 'G'
#define MSGTYPE_EXECUTIONREPORT           '8'
#define MSGTYPE_ORDERCANCELREJECT         '9'
#define MSGTYPE_IEXTRADEBUST              UINT64_C(0x554343) /* UCC */
#define MSGTYPE_BUSINESSMESSAGEREJECT     'j'

/* ExecInst (18) */
#define VALUE_EXECINST_1                   '1'
#define VALUE_EXECINST_MIDPOINT_PEG        'M'
#define VALUE_EXECINST_MARKET_PEG          'P'
#define VALUE_EXECINST_MARKET_MAKER_PEG    'Q'
#define VALUE_EXECINST_PRIMARY_PEG         'R'
#define VALUE_EXECINST_DISCRETIONARY_PEG   'd'
#define VALUE_EXECINST_ISO                 'f'
#define VALUE_EXECINST_IEX_ONLY            'i'
#define VALUE_EXECINST_DISCRETIONARY_LIMIT 'j'
#define VALUE_EXECINST_OFFSET_PEG          'o'
#define VALUE_EXECINST_ROUTER_R_TAKEN_AS_U 'r'
#define VALUE_EXECINST_ROUTER_S_TAKEN_AS_U 's'
#define VALUE_EXECINST_ROUTER_T_TAKEN_AS_U 't'
#define VALUE_EXECINST_ROUTER              'u'
#define VALUE_EXECINST_TRADE_AT_ISO        'y'
#define VALUE_EXECINST_CORPORATE_D_PEG     'z'

/* ExecTransType (20) */
#define VALUE_EXECTRANSTYPE_NEW         '0'
#define VALUE_EXECTRANSTYPE_CANCEL      '1'
#define VALUE_EXECTRANSTYPE_PENDING_NEW 'A'

/* LastMkt (30) */
#define VALUE_LASTMKT_24X_NATIONAL_EXCHANGE    UINT64_C(0x32344551) /* 24EQ */
#define VALUE_LASTMKT_NYSE_ARCA                UINT64_C(0x41524358) /* ARCX */
#define VALUE_LASTMKT_CBOE_BZX_EXCHANGE        UINT64_C(0x42415453) /* BATS */
#define VALUE_LASTMKT_CBOE_BYX_EXCHANGE        UINT64_C(0x42415459) /* BATY */
#define VALUE_LASTMKT_CBOE_EDGA_EXCHANGE       UINT64_C(0x45444741) /* EDGA */
#define VALUE_LASTMKT_CBOE_EDGX_EXCHANGE       UINT64_C(0x45444758) /* EDGX */
#define VALUE_LASTMKT_MIAX_PEARL_EQUITIES      UINT64_C(0x4550524c) /* EPRL */
#define VALUE_LASTMKT_INVESTORS_EXCHANGE       UINT64_C(0x49455847) /* IEXG */
#define VALUE_LASTMKT_LONG_TERM_STOCK_EXCHANGE UINT64_C(0x4c545345) /* LTSE */
#define VALUE_LASTMKT_MEMX_LLC                 UINT64_C(0x4d454d58) /* MEMX */
#define VALUE_LASTMKT_TEXAS_STOCK_EXCHANGE     UINT64_C(0x54585345) /* TXSE */
#define VALUE_LASTMKT_NYSE_AMERICAN            UINT64_C(0x58415345) /* XASE */
#define VALUE_LASTMKT_NASDAQ_BX                UINT64_C(0x58424f53) /* XBOS */
#define VALUE_LASTMKT_NYSE_CHICAGO             UINT64_C(0x58434849) /* XCHI */
#define VALUE_LASTMKT_NYSE_NATIONAL            UINT64_C(0x58434953) /* XCIS */
#define VALUE_LASTMKT_NASDAQ_STOCK_EXCHANGE    UINT64_C(0x584e4753) /* XNGS */
#define VALUE_LASTMKT_NEW_YORK_STOCK_EXCHANGE  UINT64_C(0x584e5953) /* XNYS */
#define VALUE_LASTMKT_NASDAQ_PSX               UINT64_C(0x5850484c) /* XPHL */

/* OrdStatus (39) */
#define VALUE_ORDSTATUS_NEW             '0'
#define VALUE_ORDSTATUS_PARTIAL_FILL    '1'
#define VALUE_ORDSTATUS_FILL            '2'
#define VALUE_ORDSTATUS_CANCELED        '4'
#define VALUE_ORDSTATUS_REPLACE         '5'
#define VALUE_ORDSTATUS_PENDING_CANCEL  '6'
#define VALUE_ORDSTATUS_REJECTED        '8'
#define VALUE_ORDSTATUS_PENDING_REPLACE 'E'

/* OrdType (40) */
#define VALUE_ORDTYPE_MARKET '1'
#define VALUE_ORDTYPE_LIMIT  '2'
#define VALUE_ORDTYPE_PEGGED 'P'

/* OrderCapacity (47) */
#define VALUE_ORDERCAPACITY_AGENCY             'A'
#define VALUE_ORDERCAPACITY_PRINCIPAL          'P'
#define VALUE_ORDERCAPACITY_RISKLESS_PRINCIPAL 'R'

/* Side (54) */
#define VALUE_SIDE_BUY               '1'
#define VALUE_SIDE_SELL_LONG         '2'
#define VALUE_SIDE_SELL_SHORT        '5'
#define VALUE_SIDE_SELL_SHORT_EXEMPT '6'

/* TimeInForce (59) */
#define VALUE_TIMEINFORCE_DAY                   '0'
#define VALUE_TIMEINFORCE_AT_THE_OPEN           '2'
#define VALUE_TIMEINFORCE_IOC                   '3'
#define VALUE_TIMEINFORCE_FOK                   '4'
#define VALUE_TIMEINFORCE_GOOD_TIL_EXTENDED_DAY '5'
#define VALUE_TIMEINFORCE_GOOD_TIL_TIME         '6'
#define VALUE_TIMEINFORCE_AT_THE_CLOSE          '7'
#define VALUE_TIMEINFORCE_SYSTEM_HOURS          'M'

/* CxlRejReason (102) */
#define VALUE_CXLREJREASON_TOO_LATE_TO_CANCEL 0
#define VALUE_CXLREJREASON_UNKNOWN_ORDER      1
#define VALUE_CXLREJREASON_EXCHANGE_OPTION    2
#define VALUE_CXLREJREASON_3                  3

/* OrdRejReason (103) */
#define VALUE_ORDREJREASON_BROKER_OPTION       0
#define VALUE_ORDREJREASON_UNKNOWN_SYMBOL      1
#define VALUE_ORDREJREASON_EXCHANGE_CLOSED     2
#define VALUE_ORDREJREASON_ORDER_EXCEEDS_LIMIT 3
#define VALUE_ORDREJREASON_TOO_LATE_TO_ENTER   4
#define VALUE_ORDREJREASON_UNKNOWN_ORDER       5

/* ExecType (150) */
#define VALUE_EXECTYPE_NEW             '0'
#define VALUE_EXECTYPE_PARTIAL_FILL    '1'
#define VALUE_EXECTYPE_FILL            '2'
#define VALUE_EXECTYPE_CANCELED        '4'
#define VALUE_EXECTYPE_REPLACE         '5'
#define VALUE_EXECTYPE_PENDING_CANCEL  '6'
#define VALUE_EXECTYPE_REJECTED        '8'
#define VALUE_EXECTYPE_PENDING_NEW     'A'
#define VALUE_EXECTYPE_RESTATED        'D'
#define VALUE_EXECTYPE_PENDING_REPLACE 'E'

/* SessionRejectReason (373) */
#define VALUE_SESSIONREJECTREASON_INVALID_TAG_NUMBER                    0
#define VALUE_SESSIONREJECTREASON_REQUIRED_TAG_MISSING                  1
#define VALUE_SESSIONREJECTREASON_TAG_NOT_DEFINED_FOR_THIS_MESSAGE_TYPE 2
#define VALUE_SESSIONREJECTREASON_UNDEFINED_TAG                         3
#define VALUE_SESSIONREJECTREASON_TAG_SPECIFIED_WITHOUT_A_VALUE         4
#define VALUE_SESSIONREJECTREASON_VALUE_IS_INCORRECT_FOR_THIS_TAG       5
#define VALUE_SESSIONREJECTREASON_INCORRECT_DATA_FORMAT_FOR_VALUE       6
#define VALUE_SESSIONREJECTREASON_DECRYPTION_PROBLEM                    7
#define VALUE_SESSIONREJECTREASON_SIGNATURE_PROBLEM                     8
#define VALUE_SESSIONREJECTREASON_COMPID_PROBLEM                        9
#define VALUE_SESSIONREJECTREASON_SENDINGTIME_ACCURACY_PROBLEM          10
#define VALUE_SESSIONREJECTREASON_INVALID_MSGTYPE                       11

/* ExecRestatementReason (378) */
#define VALUE_EXECRESTATEMENTREASON_REPRICING_OF_ORDER 3
#define VALUE_EXECRESTATEMENTREASON_STATE_CHANGE       4
#define VALUE_EXECRESTATEMENTREASON_MEORDERID_UPDATE   10

/* BusinessRejectReason (380) */
#define VALUE_BUSINESSREJECTREASON_UNSUPPORTED_MESSAGE_TYPE 3

/* CxlRejResponseTo (434) */
#define VALUE_CXLREJRESPONSETO_ORDER_CANCEL_REQUEST         '1'
#define VALUE_CXLREJRESPONSETO_ORDER_CANCEL_REPLACE_REQUEST '2'

/* LastLiquidityInd (851) */
#define VALUE_LASTLIQUIDITYIND_ADDED_LIQUIDITY              1
#define VALUE_LASTLIQUIDITYIND_REMOVED_LIQUIDITY            2
#define VALUE_LASTLIQUIDITYIND_ROUTED                       3
#define VALUE_LASTLIQUIDITYIND_AUCTION                      4
#define VALUE_LASTLIQUIDITYIND_REMOVED_LIQUIDITY_ON_RECHECK 9

/* DisplayInst (9140) */
#define VALUE_DISPLAYINST_NONE      '-'
#define VALUE_DISPLAYINST_POST_ONLY 'P'

/* RoutingInst (9303) */
#define VALUE_ROUTINGINST_NONE      '-'
#define VALUE_ROUTINGINST_TRADE_NOW 'N'

/* ExtendedExecInst (9416) */
#define VALUE_EXTENDEDEXECINST_FIXED_MIDPOINT_PEG        'F'
#define VALUE_EXTENDEDEXECINST_RETAIL                    'R'
#define VALUE_EXTENDEDEXECINST_RETAIL_LIQUIDITY_PROVIDER 'T'

/* MinQtyInstruction (9500) */
#define VALUE_MINQTYINSTRUCTION_A         'A'
#define VALUE_MINQTYINSTRUCTION_COMPOSITE 'C'
#define VALUE_MINQTYINSTRUCTION_M         'M'

/* CancelInsteadOfSlide (20003) */
#define VALUE_CANCELINSTEADOFSLIDE_SLIDE                         0
#define VALUE_CANCELINSTEADOFSLIDE_CANCEL_ORDER_INSTEAD_OF_SLIDE 3

/* CxlPxBack (20050) */
#define VALUE_CXLPXBACK_CANCEL_ORDER 'C'
#define VALUE_CXLPXBACK_NO_ACTION    'N'
#define VALUE_CXLPXBACK_U            'U'

/* RestateOnEntry (20051) */
#define VALUE_RESTATEONENTRY_NO_RESTATE 0
#define VALUE_RESTATEONENTRY_RESTATE    1

/* SigVersion (20067) */
#define VALUE_SIGVERSION_SIGNAL_V7     2
#define VALUE_SIGVERSION_ULTRA_PASSIVE 3

/* STPReason (21004) */
#define VALUE_STPREASON_CANCEL_BOTH    'B'
#define VALUE_STPREASON_D              'D'
#define VALUE_STPREASON_CANCEL_NEWEST  'N'
#define VALUE_STPREASON_CANCEL_OLDEST  'O'
#define VALUE_STPREASON_CANCEL_SMALLER 'S'

static int hf_iexequities_orderentry_account;
static int hf_iexequities_orderentry_avgprice;
static int hf_iexequities_orderentry_beginseqno;
static int hf_iexequities_orderentry_beginstring;
static int hf_iexequities_orderentry_bodylength;
static int hf_iexequities_orderentry_checksum;
static int hf_iexequities_orderentry_clordid;
static int hf_iexequities_orderentry_cumqty;
static int hf_iexequities_orderentry_endseqno;
static int hf_iexequities_orderentry_execid;
static int hf_iexequities_orderentry_execinst;
static int hf_iexequities_orderentry_execrefid;
static int hf_iexequities_orderentry_exectranstype;
static int hf_iexequities_orderentry_handlinst;
static int hf_iexequities_orderentry_lastmkt;
static int hf_iexequities_orderentry_lastpx;
static int hf_iexequities_orderentry_lastshares;
static int hf_iexequities_orderentry_msgseqnum;
static int hf_iexequities_orderentry_msgtype;
static int hf_iexequities_orderentry_newseqno;
static int hf_iexequities_orderentry_orderid;
static int hf_iexequities_orderentry_orderqty;
static int hf_iexequities_orderentry_ordstatus;
static int hf_iexequities_orderentry_ordtype;
static int hf_iexequities_orderentry_origclordid;
static int hf_iexequities_orderentry_origtime;
static int hf_iexequities_orderentry_possdupflag;
static int hf_iexequities_orderentry_price;
static int hf_iexequities_orderentry_refseqnum;
static int hf_iexequities_orderentry_ordercapacity;
static int hf_iexequities_orderentry_sendercompid;
static int hf_iexequities_orderentry_sendingtime;
static int hf_iexequities_orderentry_side;
static int hf_iexequities_orderentry_symbol;
static int hf_iexequities_orderentry_targetcompid;
static int hf_iexequities_orderentry_text;
static int hf_iexequities_orderentry_timeinforce;
static int hf_iexequities_orderentry_transacttime;
static int hf_iexequities_orderentry_symbolsfx;
static int hf_iexequities_orderentry_possresend;
static int hf_iexequities_orderentry_cxlrejreason;
static int hf_iexequities_orderentry_ordrejreason;
static int hf_iexequities_orderentry_heartbtint;
static int hf_iexequities_orderentry_clientid;
static int hf_iexequities_orderentry_minqty;
static int hf_iexequities_orderentry_maxfloor;
static int hf_iexequities_orderentry_testreqid;
static int hf_iexequities_orderentry_locatereqd;
static int hf_iexequities_orderentry_onbehalfofcompid;
static int hf_iexequities_orderentry_origsendingtime;
static int hf_iexequities_orderentry_gapfillflag;
static int hf_iexequities_orderentry_expiretime;
static int hf_iexequities_orderentry_delivertocompid;
static int hf_iexequities_orderentry_exectype;
static int hf_iexequities_orderentry_leavesqty;
static int hf_iexequities_orderentry_secondaryorderid;
static int hf_iexequities_orderentry_pegdifference;
static int hf_iexequities_orderentry_refmsgtype;
static int hf_iexequities_orderentry_sessionrejectreason;
static int hf_iexequities_orderentry_contrabroker;
static int hf_iexequities_orderentry_execrestatementreason;
static int hf_iexequities_orderentry_businessrejectreason;
static int hf_iexequities_orderentry_nocontrabrokers;
static int hf_iexequities_orderentry_cxlrejresponseto;
static int hf_iexequities_orderentry_lastliquidityind;
static int hf_iexequities_orderentry_trdmatchid;
static int hf_iexequities_orderentry_antiinternalizationqualifiersaiqid;
static int hf_iexequities_orderentry_displayrange;
static int hf_iexequities_orderentry_investorid;
static int hf_iexequities_orderentry_displayinst;
static int hf_iexequities_orderentry_routinginst;
static int hf_iexequities_orderentry_extendedexecinst;
static int hf_iexequities_orderentry_minqtyinstruction;
static int hf_iexequities_orderentry_effectivelimitprice;
static int hf_iexequities_orderentry_displayprice;
static int hf_iexequities_orderentry_tradeliquidityindicator;
static int hf_iexequities_orderentry_feecode;
static int hf_iexequities_orderentry_cancelinsteadofslide;
static int hf_iexequities_orderentry_cxlpxback;
static int hf_iexequities_orderentry_restateonentry;
static int hf_iexequities_orderentry_sigversion;
static int hf_iexequities_orderentry_stpreason;
static int hf_iexequities_orderentry_meorderid;

static int hf_iexequities_orderentry_checksum_status;
static int hf_iexequities_orderentry_expected_sequence;
static int hf_iexequities_orderentry_invalid_value;
static int hf_iexequities_orderentry_undefined_field;
static int hf_iexequities_orderentry_malformed_field;
static int hf_iexequities_orderentry_continuation;

static int ett_iexequities_orderentry;
static int ett_iexequities_orderentry_group;
static int ett_iexequities_orderentry_entry;

static expert_field ei_iexequities_orderentry_field_malformed;
static expert_field ei_iexequities_orderentry_field_required;
static expert_field ei_iexequities_orderentry_field_repeated;
static expert_field ei_iexequities_orderentry_field_undefined;
static expert_field ei_iexequities_orderentry_field_order;
static expert_field ei_iexequities_orderentry_value_empty;
static expert_field ei_iexequities_orderentry_value_invalid;
static expert_field ei_iexequities_orderentry_value_unlisted;
static expert_field ei_iexequities_orderentry_value_long;
static expert_field ei_iexequities_orderentry_group_count;
static expert_field ei_iexequities_orderentry_data_length;
static expert_field ei_iexequities_orderentry_body_length;
static expert_field ei_iexequities_orderentry_checksum;
static expert_field ei_iexequities_orderentry_message_unknown;
static expert_field ei_iexequities_orderentry_message_side;
static expert_field ei_iexequities_orderentry_sequence_gap;
static expert_field ei_iexequities_orderentry_sequence_low;
static expert_field ei_iexequities_orderentry_sequence_duplicate;
static expert_field ei_iexequities_orderentry_sequence_reset;
static expert_field ei_iexequities_orderentry_sequence_lowered;

/* Preferences */
static bool iexequities_orderentry_desegment = true;

/* Byte that ends every field */
#define SOH 0x01

/* Every message starts with this */
#define FRAME_START "8=FIX"
#define FRAME_START_SIZE ((int)sizeof(FRAME_START) - 1)

/* The BodyLength and CheckSum fields up to their values */
#define BODY_LENGTH_START "9="
#define BODY_LENGTH_START_SIZE ((int)sizeof(BODY_LENGTH_START) - 1)
#define CHECKSUM_START "10="
#define CHECKSUM_START_SIZE ((int)sizeof(CHECKSUM_START) - 1)

/* Bytes past what BodyLength counts: the CheckSum field */
#define TRAILER_SIZE 7

/* A field as it lies in the buffer: tag=value SOH */
typedef struct {
    uint32_t tag;
    int      start;  /* offset of the tag */
    int      value;  /* offset of the value */
    int      length; /* size of the value */
    int      next;   /* offset past the SOH */
} fix_field;

/* The message being read */
typedef struct {
    tvbuff_t      *tvb;
    packet_info   *pinfo;
    const uint8_t *data;
    int            end;    /* offset of the checksum field */
    bool           whole;  /* was all of it captured */
    proto_tree    *tree;   /* where the next field goes */
    proto_item    *item;   /* the message */
    proto_item    *field;  /* the last field added */
    uint64_t       number; /* its value where it is a number, else zero */

    /* What the message says about its session, zero where it does not */
    proto_item    *sequence_item;
    uint64_t       sequence;
    uint64_t       new_sequence;
    bool           gap_fill;
    bool           reset;
    bool           duplicate;
} fix_message;

/* Connection roles, Client is the initiator, Exchange is the acceptor */
#define ROLE_RESOLVE   0
#define ROLE_INITIATOR 1
#define ROLE_ACCEPTOR  2

static int iexequities_orderentry_assume_role = ROLE_RESOLVE;
static unsigned iexequities_orderentry_acceptor_port = 0;
static bool iexequities_orderentry_swap_sides = false;

static const enum_val_t iexequities_orderentry_assume_role_vals[] = {
    { "resolve", "Resolve from the conversation", ROLE_RESOLVE },
    { "initiator", "Initiator (Client)", ROLE_INITIATOR },
    { "acceptor", "Acceptor (Exchange)", ROLE_ACCEPTOR },
    { NULL, NULL, 0 }
};

static const true_false_string iexequities_orderentry_flag_tfs = { "Yes", "No" };

static const value_string iexequities_orderentry_exectranstype_vals[] = {
    { VALUE_EXECTRANSTYPE_NEW, "NEW" },
    { VALUE_EXECTRANSTYPE_CANCEL, "CANCEL" },
    { VALUE_EXECTRANSTYPE_PENDING_NEW, "Pending new" },
    { 0, NULL }
};

static const value_string iexequities_orderentry_ordstatus_vals[] = {
    { VALUE_ORDSTATUS_NEW, "NEW" },
    { VALUE_ORDSTATUS_PARTIAL_FILL, "Partial fill" },
    { VALUE_ORDSTATUS_FILL, "FILL" },
    { VALUE_ORDSTATUS_CANCELED, "CANCELED" },
    { VALUE_ORDSTATUS_REPLACE, "REPLACE" },
    { VALUE_ORDSTATUS_PENDING_CANCEL, "Pending cancel" },
    { VALUE_ORDSTATUS_REJECTED, "REJECTED" },
    { VALUE_ORDSTATUS_PENDING_REPLACE, "Pending replace" },
    { 0, NULL }
};

static const value_string iexequities_orderentry_ordtype_vals[] = {
    { VALUE_ORDTYPE_MARKET, "MARKET" },
    { VALUE_ORDTYPE_LIMIT, "LIMIT" },
    { VALUE_ORDTYPE_PEGGED, "PEGGED" },
    { 0, NULL }
};

static const value_string iexequities_orderentry_ordercapacity_vals[] = {
    { VALUE_ORDERCAPACITY_AGENCY, "AGENCY" },
    { VALUE_ORDERCAPACITY_PRINCIPAL, "PRINCIPAL" },
    { VALUE_ORDERCAPACITY_RISKLESS_PRINCIPAL, "Riskless principal" },
    { 0, NULL }
};

static const value_string iexequities_orderentry_side_vals[] = {
    { VALUE_SIDE_BUY, "BUY" },
    { VALUE_SIDE_SELL_LONG, "Sell long" },
    { VALUE_SIDE_SELL_SHORT, "Sell short" },
    { VALUE_SIDE_SELL_SHORT_EXEMPT, "Sell short exempt" },
    { 0, NULL }
};

static const value_string iexequities_orderentry_timeinforce_vals[] = {
    { VALUE_TIMEINFORCE_DAY, "DAY" },
    { VALUE_TIMEINFORCE_AT_THE_OPEN, "At the open" },
    { VALUE_TIMEINFORCE_IOC, "IOC" },
    { VALUE_TIMEINFORCE_FOK, "FOK" },
    { VALUE_TIMEINFORCE_GOOD_TIL_EXTENDED_DAY, "Good til extended day" },
    { VALUE_TIMEINFORCE_GOOD_TIL_TIME, "Good til time" },
    { VALUE_TIMEINFORCE_AT_THE_CLOSE, "At the close" },
    { VALUE_TIMEINFORCE_SYSTEM_HOURS, "System hours" },
    { 0, NULL }
};

static const val64_string iexequities_orderentry_cxlrejreason_vals[] = {
    { VALUE_CXLREJREASON_TOO_LATE_TO_CANCEL, "Too late to cancel" },
    { VALUE_CXLREJREASON_UNKNOWN_ORDER, "Unknown order" },
    { VALUE_CXLREJREASON_EXCHANGE_OPTION, "Exchange option" },
    { VALUE_CXLREJREASON_3, "Already pending cancel or pending replace" },
    { 0, NULL }
};

static const val64_string iexequities_orderentry_ordrejreason_vals[] = {
    { VALUE_ORDREJREASON_BROKER_OPTION, "Broker option" },
    { VALUE_ORDREJREASON_UNKNOWN_SYMBOL, "Unknown symbol" },
    { VALUE_ORDREJREASON_EXCHANGE_CLOSED, "Exchange closed" },
    { VALUE_ORDREJREASON_ORDER_EXCEEDS_LIMIT, "Order exceeds limit" },
    { VALUE_ORDREJREASON_TOO_LATE_TO_ENTER, "Too late to enter" },
    { VALUE_ORDREJREASON_UNKNOWN_ORDER, "Unknown order" },
    { 0, NULL }
};

static const true_false_string iexequities_orderentry_locatereqd_tfs = {
    "Yes",
    "Locate not required"
};

static const true_false_string iexequities_orderentry_gapfillflag_tfs = {
    "Gap fill message",
    "Sequence reset"
};

static const value_string iexequities_orderentry_exectype_vals[] = {
    { VALUE_EXECTYPE_NEW, "NEW" },
    { VALUE_EXECTYPE_PARTIAL_FILL, "Partial fill" },
    { VALUE_EXECTYPE_FILL, "FILL" },
    { VALUE_EXECTYPE_CANCELED, "CANCELED" },
    { VALUE_EXECTYPE_REPLACE, "REPLACE" },
    { VALUE_EXECTYPE_PENDING_CANCEL, "Pending cancel" },
    { VALUE_EXECTYPE_REJECTED, "REJECTED" },
    { VALUE_EXECTYPE_PENDING_NEW, "Pending new" },
    { VALUE_EXECTYPE_RESTATED, "RESTATED" },
    { VALUE_EXECTYPE_PENDING_REPLACE, "Pending replace" },
    { 0, NULL }
};

static const val64_string iexequities_orderentry_sessionrejectreason_vals[] = {
    { VALUE_SESSIONREJECTREASON_INVALID_TAG_NUMBER, "Invalid tag number" },
    { VALUE_SESSIONREJECTREASON_REQUIRED_TAG_MISSING, "Required tag missing" },
    { VALUE_SESSIONREJECTREASON_TAG_NOT_DEFINED_FOR_THIS_MESSAGE_TYPE, "Tag not defined for this message type" },
    { VALUE_SESSIONREJECTREASON_UNDEFINED_TAG, "Undefined tag" },
    { VALUE_SESSIONREJECTREASON_TAG_SPECIFIED_WITHOUT_A_VALUE, "Tag specified without a value" },
    { VALUE_SESSIONREJECTREASON_VALUE_IS_INCORRECT_FOR_THIS_TAG, "Value is incorrect for this tag" },
    { VALUE_SESSIONREJECTREASON_INCORRECT_DATA_FORMAT_FOR_VALUE, "Incorrect data format for value" },
    { VALUE_SESSIONREJECTREASON_DECRYPTION_PROBLEM, "Decryption problem" },
    { VALUE_SESSIONREJECTREASON_SIGNATURE_PROBLEM, "Signature problem" },
    { VALUE_SESSIONREJECTREASON_COMPID_PROBLEM, "Compid problem" },
    { VALUE_SESSIONREJECTREASON_SENDINGTIME_ACCURACY_PROBLEM, "Sendingtime accuracy problem" },
    { VALUE_SESSIONREJECTREASON_INVALID_MSGTYPE, "Invalid msgtype" },
    { 0, NULL }
};

static const val64_string iexequities_orderentry_execrestatementreason_vals[] = {
    { VALUE_EXECRESTATEMENTREASON_REPRICING_OF_ORDER, "Repricing of order" },
    { VALUE_EXECRESTATEMENTREASON_STATE_CHANGE, "State change" },
    { VALUE_EXECRESTATEMENTREASON_MEORDERID_UPDATE, "MEOrderID update" },
    { 0, NULL }
};

static const val64_string iexequities_orderentry_businessrejectreason_vals[] = {
    { VALUE_BUSINESSREJECTREASON_UNSUPPORTED_MESSAGE_TYPE, "Unsupported Message Type" },
    { 0, NULL }
};

static const value_string iexequities_orderentry_cxlrejresponseto_vals[] = {
    { VALUE_CXLREJRESPONSETO_ORDER_CANCEL_REQUEST, "Order cancel request" },
    { VALUE_CXLREJRESPONSETO_ORDER_CANCEL_REPLACE_REQUEST, "Order cancel replace request" },
    { 0, NULL }
};

static const val64_string iexequities_orderentry_lastliquidityind_vals[] = {
    { VALUE_LASTLIQUIDITYIND_ADDED_LIQUIDITY, "Added liquidity" },
    { VALUE_LASTLIQUIDITYIND_REMOVED_LIQUIDITY, "Removed liquidity" },
    { VALUE_LASTLIQUIDITYIND_ROUTED, "ROUTED" },
    { VALUE_LASTLIQUIDITYIND_AUCTION, "AUCTION" },
    { VALUE_LASTLIQUIDITYIND_REMOVED_LIQUIDITY_ON_RECHECK, "Removed liquidity on recheck" },
    { 0, NULL }
};

static const value_string iexequities_orderentry_displayinst_vals[] = {
    { VALUE_DISPLAYINST_NONE, "None" },
    { VALUE_DISPLAYINST_POST_ONLY, "Post only" },
    { 0, NULL }
};

static const value_string iexequities_orderentry_routinginst_vals[] = {
    { VALUE_ROUTINGINST_NONE, "None" },
    { VALUE_ROUTINGINST_TRADE_NOW, "Trade now" },
    { 0, NULL }
};

static const value_string iexequities_orderentry_extendedexecinst_vals[] = {
    { VALUE_EXTENDEDEXECINST_FIXED_MIDPOINT_PEG, "Fixed midpoint peg" },
    { VALUE_EXTENDEDEXECINST_RETAIL, "RETAIL" },
    { VALUE_EXTENDEDEXECINST_RETAIL_LIQUIDITY_PROVIDER, "Retail liquidity provider" },
    { 0, NULL }
};

static const value_string iexequities_orderentry_minqtyinstruction_vals[] = {
    { VALUE_MINQTYINSTRUCTION_A, "Minimum execution size with aon remaining" },
    { VALUE_MINQTYINSTRUCTION_COMPOSITE, "COMPOSITE" },
    { VALUE_MINQTYINSTRUCTION_M, "Minimum execution size with cancel remaining" },
    { 0, NULL }
};

static const val64_string iexequities_orderentry_cancelinsteadofslide_vals[] = {
    { VALUE_CANCELINSTEADOFSLIDE_SLIDE, "Slide" },
    { VALUE_CANCELINSTEADOFSLIDE_CANCEL_ORDER_INSTEAD_OF_SLIDE, "Cancel order instead of slide" },
    { 0, NULL }
};

static const value_string iexequities_orderentry_cxlpxback_vals[] = {
    { VALUE_CXLPXBACK_CANCEL_ORDER, "Cancel order" },
    { VALUE_CXLPXBACK_NO_ACTION, "No action" },
    { VALUE_CXLPXBACK_U, "Re-price to the less aggressive of the order's limit price or the NBB (for buys)/NBO (for sells)" },
    { 0, NULL }
};

static const val64_string iexequities_orderentry_restateonentry_vals[] = {
    { VALUE_RESTATEONENTRY_NO_RESTATE, "No restate" },
    { VALUE_RESTATEONENTRY_RESTATE, "Restate" },
    { 0, NULL }
};

static const val64_string iexequities_orderentry_sigversion_vals[] = {
    { VALUE_SIGVERSION_SIGNAL_V7, "Signal v7" },
    { VALUE_SIGVERSION_ULTRA_PASSIVE, "Ultra-Passive" },
    { 0, NULL }
};

static const value_string iexequities_orderentry_stpreason_vals[] = {
    { VALUE_STPREASON_CANCEL_BOTH, "Cancel both" },
    { VALUE_STPREASON_D, "Decrement larger original order quantity and cancel smaller" },
    { VALUE_STPREASON_CANCEL_NEWEST, "Cancel newest" },
    { VALUE_STPREASON_CANCEL_OLDEST, "Cancel oldest" },
    { VALUE_STPREASON_CANCEL_SMALLER, "Cancel smaller" },
    { 0, NULL }
};

/* Read the field at an offset, false where it is not tag=value */
static inline bool
read_field(const fix_message *message, int offset, fix_field *field)
{
    const uint8_t *data = message->data;
    const uint8_t *soh;
    const int end = message->end;
    uint32_t tag = 0;
    int at = offset;

    while (at < end && at - offset < 9 && g_ascii_isdigit(data[at])) {
        tag = tag * 10 + (data[at] - '0');
        at++;
    }

    if (at == offset || at >= end || data[at] != '=') {
        return false;
    }

    at++;
    soh = (const uint8_t *)memchr(data + at, SOH, end - at);

    if (soh == NULL) {
        return false;
    }

    field->tag = tag;
    field->start = offset;
    field->value = at;
    field->length = (int)(soh - data) - at;
    field->next = at + field->length + 1;

    return true;
}

/* Show bytes that are not a field, returning the offset past them */
static int
skip_malformed(fix_message *message, int offset)
{
    const uint8_t *soh = (const uint8_t *)memchr(message->data + offset, SOH, message->end - offset);
    int next = message->end;

    if (soh != NULL) {
        next = (int)(soh - message->data) + 1;
    }

    message->field = proto_tree_add_item(message->tree, hf_iexequities_orderentry_malformed_field, message->tvb, offset, next - offset, ENC_NA);

    /* The last field of a message cut short is not malformed */
    if (message->whole || soh != NULL) {
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_field_malformed);
    }

    return next;
}

/* Read the next field, past any bytes that are not one */
static inline bool
next_field(fix_message *message, int offset, fix_field *field)
{
    while (offset < message->end) {
        if (read_field(message, offset, field)) {
            return true;
        }
        offset = skip_malformed(message, offset);
    }

    return false;
}

/* A value of up to eight bytes as a number to switch on, zero where it is longer */
static inline uint64_t
pack_value(const fix_message *message, const fix_field *field)
{
    const uint8_t *value = message->data + field->value;
    uint64_t packed = 0;

    if (field->length > 8) {
        return 0;
    }

    for (int index = 0; index < field->length; index++) {
        packed = packed << 8 | value[index];
    }

    return packed;
}

/* Digits as a number, false where they are not all digits or are too many */
static inline bool
read_digits(const uint8_t *digits, int length, uint64_t *number)
{
    uint64_t value = 0;

    if (length < 1 || length > 19) {
        return false;
    }

    for (int index = 0; index < length; index++) {
        if (!g_ascii_isdigit(digits[index])) {
            return false;
        }
        value = value * 10 + (digits[index] - '0');
    }

    *number = value;
    return true;
}

/* Show a value that is not of its field's type */
static void
add_invalid(fix_message *message, int hf, const fix_field *field)
{
    const char *value = (const char *)tvb_get_string_enc(message->pinfo->pool, message->tvb, field->value, field->length, ENC_UTF_8);

    message->number = 0;
    message->field = proto_tree_add_string_format(message->tree, hf_iexequities_orderentry_invalid_value, message->tvb, field->value, field->length,
        value, "%s: %s", proto_registrar_get_name(hf), value);

    if (field->length == 0) {
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_empty);
    } else {
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_invalid);
    }
}

static void
add_text(fix_message *message, int hf, const fix_field *field)
{
    message->number = 0;
    message->field = proto_tree_add_item(message->tree, hf, message->tvb, field->value, field->length, ENC_UTF_8);

    if (field->length == 0) {
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_empty);
    }
}

static bool
add_character(fix_message *message, int hf, const fix_field *field)
{
    if (field->length != 1) {
        add_invalid(message, hf, field);
        return false;
    }

    message->number = message->data[field->value];
    message->field = proto_tree_add_uint(message->tree, hf, message->tvb, field->value, 1, (uint32_t)message->number);
    return true;
}

static void
add_boolean(fix_message *message, int hf, const fix_field *field)
{
    uint8_t value = 0;

    if (field->length == 1) {
        value = message->data[field->value];
    }

    if (value != 'Y' && value != 'N') {
        add_invalid(message, hf, field);
        return;
    }

    message->number = value == 'Y';
    message->field = proto_tree_add_boolean(message->tree, hf, message->tvb, field->value, 1, message->number);
}

static bool
add_unsigned(fix_message *message, int hf, const fix_field *field)
{
    if (!read_digits(message->data + field->value, field->length, &message->number)) {
        add_invalid(message, hf, field);
        return false;
    }

    message->field = proto_tree_add_uint64(message->tree, hf, message->tvb, field->value, field->length, message->number);
    return true;
}

static bool
add_signed(fix_message *message, int hf, const fix_field *field)
{
    const uint8_t *value = message->data + field->value;
    const int sign = field->length > 1 && value[0] == '-';
    int64_t number;

    if (!read_digits(value + sign, field->length - sign, &message->number) || message->number > INT64_MAX) {
        add_invalid(message, hf, field);
        return false;
    }

    number = (int64_t)message->number;
    if (sign) {
        number = -number;
    }

    message->number = (uint64_t)number;
    message->field = proto_tree_add_int64(message->tree, hf, message->tvb, field->value, field->length, number);
    return true;
}

/* Digits a double holds exactly */
#define DECIMAL_DIGITS 15

static void
add_decimal(fix_message *message, int hf, const fix_field *field)
{
    static const double scales[DECIMAL_DIGITS + 1] = {
        1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15
    };
    const uint8_t *value = message->data + field->value;
    const int sign = field->length > 0 && value[0] == '-';
    uint64_t mantissa = 0;
    int digits = 0;
    int point = -1;
    double number;

    for (int index = sign; index < field->length; index++) {
        if (g_ascii_isdigit(value[index])) {
            if (digits < DECIMAL_DIGITS) {
                mantissa = mantissa * 10 + (value[index] - '0');
            }
            digits++;
        } else if (value[index] == '.' && point < 0) {
            point = digits;
        } else {
            digits = 0;
            break;
        }
    }

    if (digits == 0) {
        add_invalid(message, hf, field);
        return;
    }

    if (digits <= DECIMAL_DIGITS) {
        int scale = 0;

        if (point >= 0) {
            scale = digits - point;
        }

        number = (double)mantissa / scales[scale];
        if (sign) {
            number = -number;
        }
    } else {
        number = g_ascii_strtod(wmem_strndup(message->pinfo->pool, (const char *)value, field->length), NULL);
    }

    message->number = 0;
    message->field = proto_tree_add_double(message->tree, hf, message->tvb, field->value, field->length, number);
}

/* YYYYMMDD-HH:MM:SS with up to nine digits of a second */
static void
add_timestamp(fix_message *message, int hf, const fix_field *field)
{
    const uint8_t *value = message->data + field->value;
    const int digits = field->length - 18;
    uint64_t date, hour, minute, second;
    uint64_t fraction = 0;
    int64_t year, month, day, days;
    nstime_t moment;

    if (field->length < 17 || digits == 0 || digits > 9
        || value[8] != '-' || value[11] != ':' || value[14] != ':'
        || !read_digits(value, 8, &date) || !read_digits(value + 9, 2, &hour)
        || !read_digits(value + 12, 2, &minute) || !read_digits(value + 15, 2, &second)
        || (digits > 0 && (value[17] != '.' || !read_digits(value + 18, digits, &fraction)))
        || date % 10000 / 100 < 1 || date % 10000 / 100 > 12 || date % 100 < 1 || date % 100 > 31
        || hour > 23 || minute > 59 || second > 60) {
        add_invalid(message, hf, field);
        return;
    }

    for (int index = digits; index < 9 && fraction != 0; index++) {
        fraction *= 10;
    }

    /* Days since 1970, counting years from March so a leap day ends its year */
    year = (int64_t)(date / 10000);
    month = (int64_t)(date % 10000 / 100);
    day = (int64_t)(date % 100);
    if (month <= 2) {
        year--;
        month += 12;
    }
    days = 365 * year + year / 4 - year / 100 + year / 400 + (153 * (month - 3) + 2) / 5 + day - 1 - 719468;

    moment.secs = (time_t)(days * 86400 + (int64_t)(hour * 3600 + minute * 60 + second));
    moment.nsecs = (int)fraction;

    message->number = 0;
    message->field = proto_tree_add_time(message->tree, hf, message->tvb, field->value, field->length, &moment);
}

/* Name a value the specification lists, or say it does not list it */
static void
name_value(fix_message *message, const char *name)
{
    if (name != NULL) {
        proto_item_append_text(message->field, " (%s)", name);
    } else {
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_unlisted);
    }
}

/* A field's bit in its word of the fields seen */
#define SEEN_BIT(index) (UINT64_C(1) << ((index) % 64))

static inline bool
is_seen(const uint64_t *seen, unsigned index)
{
    return (seen[index / 64] & SEEN_BIT(index)) != 0;
}

/* Note that a field was read, or that it was read before */
static inline void
mark_field(fix_message *message, uint64_t *seen, unsigned index)
{
    if (is_seen(seen, index)) {
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_field_repeated);
    }

    seen[index / 64] |= SEEN_BIT(index);
}

/* Say a required field is missing */
static void
add_missing(fix_message *message, proto_item *item, int hf)
{
    expert_add_info_format(message->pinfo, item, &ei_iexequities_orderentry_field_required, "Required field is missing: %s", proto_registrar_get_name(hf));
}

/* Note a value longer than its field allows */
static inline void
limit_value(fix_message *message, const fix_field *field, int size)
{
    if (field->length > size) {
        expert_add_info_format(message->pinfo, message->field, &ei_iexequities_orderentry_value_long, "Value is %d bytes, the specification allows %d", field->length, size);
    }
}

/* ExecInst (18) */
static const char *
name_execinst_field(const fix_message *message, const fix_field *field)
{
    switch (pack_value(message, field)) {
    case VALUE_EXECINST_1: return "Automated execution order private no broker intervention";
    case VALUE_EXECINST_MIDPOINT_PEG: return "Midpoint peg";
    case VALUE_EXECINST_MARKET_PEG: return "Market peg";
    case VALUE_EXECINST_MARKET_MAKER_PEG: return "Market maker peg";
    case VALUE_EXECINST_PRIMARY_PEG: return "Primary peg";
    case VALUE_EXECINST_DISCRETIONARY_PEG: return "Discretionary peg";
    case VALUE_EXECINST_ISO: return "ISO";
    case VALUE_EXECINST_IEX_ONLY: return "Iex only";
    case VALUE_EXECINST_DISCRETIONARY_LIMIT: return "Discretionary limit";
    case VALUE_EXECINST_OFFSET_PEG: return "Offset peg";
    case VALUE_EXECINST_ROUTER_R_TAKEN_AS_U: return "Router r, taken as u";
    case VALUE_EXECINST_ROUTER_S_TAKEN_AS_U: return "Router s, taken as u";
    case VALUE_EXECINST_ROUTER_T_TAKEN_AS_U: return "Router t, taken as u";
    case VALUE_EXECINST_ROUTER: return "ROUTER";
    case VALUE_EXECINST_TRADE_AT_ISO: return "Trade at iso";
    case VALUE_EXECINST_CORPORATE_D_PEG: return "Corporate d peg";
    default: break;
    }

    return NULL;
}

static void
add_execinst_field(fix_message *message, const fix_field *field)
{
    const int end = field->value + field->length;
    fix_field code = *field;

    add_text(message, hf_iexequities_orderentry_execinst, field);

    while (code.value < end) {
        const uint8_t *space = (const uint8_t *)memchr(message->data + code.value, ' ', end - code.value);
        int stop = end;

        if (space != NULL) {
            stop = (int)(space - message->data);
        }

        code.length = stop - code.value;
        name_value(message, name_execinst_field(message, &code));
        code.value += code.length + 1;
    }
}

/* ExecTransType (20) */
static void
add_exectranstype_field(fix_message *message, const fix_field *field)
{
    if (!add_character(message, hf_iexequities_orderentry_exectranstype, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_EXECTRANSTYPE_NEW:
    case VALUE_EXECTRANSTYPE_CANCEL:
    case VALUE_EXECTRANSTYPE_PENDING_NEW:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_unlisted);
        break;
    }
}

/* LastMkt (30) */
static const char *
name_lastmkt_field(const fix_message *message, const fix_field *field)
{
    switch (pack_value(message, field)) {
    case VALUE_LASTMKT_24X_NATIONAL_EXCHANGE: return "24x national exchange";
    case VALUE_LASTMKT_NYSE_ARCA: return "Nyse arca";
    case VALUE_LASTMKT_CBOE_BZX_EXCHANGE: return "Cboe bzx exchange";
    case VALUE_LASTMKT_CBOE_BYX_EXCHANGE: return "Cboe byx exchange";
    case VALUE_LASTMKT_CBOE_EDGA_EXCHANGE: return "Cboe edga exchange";
    case VALUE_LASTMKT_CBOE_EDGX_EXCHANGE: return "Cboe edgx exchange";
    case VALUE_LASTMKT_MIAX_PEARL_EQUITIES: return "Miax pearl equities";
    case VALUE_LASTMKT_INVESTORS_EXCHANGE: return "Investors exchange";
    case VALUE_LASTMKT_LONG_TERM_STOCK_EXCHANGE: return "Long term stock exchange";
    case VALUE_LASTMKT_MEMX_LLC: return "Memx llc";
    case VALUE_LASTMKT_TEXAS_STOCK_EXCHANGE: return "Texas stock exchange";
    case VALUE_LASTMKT_NYSE_AMERICAN: return "Nyse american";
    case VALUE_LASTMKT_NASDAQ_BX: return "Nasdaq bx";
    case VALUE_LASTMKT_NYSE_CHICAGO: return "Nyse chicago";
    case VALUE_LASTMKT_NYSE_NATIONAL: return "Nyse national";
    case VALUE_LASTMKT_NASDAQ_STOCK_EXCHANGE: return "Nasdaq stock exchange";
    case VALUE_LASTMKT_NEW_YORK_STOCK_EXCHANGE: return "New york stock exchange";
    case VALUE_LASTMKT_NASDAQ_PSX: return "Nasdaq psx";
    default: break;
    }

    return NULL;
}

static void
add_lastmkt_field(fix_message *message, const fix_field *field)
{
    add_text(message, hf_iexequities_orderentry_lastmkt, field);
    name_value(message, name_lastmkt_field(message, field));
}

/* OrdStatus (39) */
static void
add_ordstatus_field(fix_message *message, const fix_field *field)
{
    if (!add_character(message, hf_iexequities_orderentry_ordstatus, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_ORDSTATUS_NEW:
    case VALUE_ORDSTATUS_PARTIAL_FILL:
    case VALUE_ORDSTATUS_FILL:
    case VALUE_ORDSTATUS_CANCELED:
    case VALUE_ORDSTATUS_REPLACE:
    case VALUE_ORDSTATUS_PENDING_CANCEL:
    case VALUE_ORDSTATUS_REJECTED:
    case VALUE_ORDSTATUS_PENDING_REPLACE:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_unlisted);
        break;
    }
}

/* OrdType (40) */
static void
add_ordtype_field(fix_message *message, const fix_field *field)
{
    if (!add_character(message, hf_iexequities_orderentry_ordtype, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_ORDTYPE_MARKET:
    case VALUE_ORDTYPE_LIMIT:
    case VALUE_ORDTYPE_PEGGED:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_unlisted);
        break;
    }
}

/* OrderCapacity (47) */
static void
add_ordercapacity_field(fix_message *message, const fix_field *field)
{
    if (!add_character(message, hf_iexequities_orderentry_ordercapacity, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_ORDERCAPACITY_AGENCY:
    case VALUE_ORDERCAPACITY_PRINCIPAL:
    case VALUE_ORDERCAPACITY_RISKLESS_PRINCIPAL:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_unlisted);
        break;
    }
}

/* Side (54) */
static void
add_side_field(fix_message *message, const fix_field *field)
{
    if (!add_character(message, hf_iexequities_orderentry_side, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_SIDE_BUY:
    case VALUE_SIDE_SELL_LONG:
    case VALUE_SIDE_SELL_SHORT:
    case VALUE_SIDE_SELL_SHORT_EXEMPT:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_unlisted);
        break;
    }
}

/* TimeInForce (59) */
static void
add_timeinforce_field(fix_message *message, const fix_field *field)
{
    if (!add_character(message, hf_iexequities_orderentry_timeinforce, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_TIMEINFORCE_DAY:
    case VALUE_TIMEINFORCE_AT_THE_OPEN:
    case VALUE_TIMEINFORCE_IOC:
    case VALUE_TIMEINFORCE_FOK:
    case VALUE_TIMEINFORCE_GOOD_TIL_EXTENDED_DAY:
    case VALUE_TIMEINFORCE_GOOD_TIL_TIME:
    case VALUE_TIMEINFORCE_AT_THE_CLOSE:
    case VALUE_TIMEINFORCE_SYSTEM_HOURS:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_unlisted);
        break;
    }
}

/* CxlRejReason (102) */
static void
add_cxlrejreason_field(fix_message *message, const fix_field *field)
{
    if (!add_signed(message, hf_iexequities_orderentry_cxlrejreason, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_CXLREJREASON_TOO_LATE_TO_CANCEL:
    case VALUE_CXLREJREASON_UNKNOWN_ORDER:
    case VALUE_CXLREJREASON_EXCHANGE_OPTION:
    case VALUE_CXLREJREASON_3:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_unlisted);
        break;
    }
}

/* OrdRejReason (103) */
static void
add_ordrejreason_field(fix_message *message, const fix_field *field)
{
    if (!add_signed(message, hf_iexequities_orderentry_ordrejreason, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_ORDREJREASON_BROKER_OPTION:
    case VALUE_ORDREJREASON_UNKNOWN_SYMBOL:
    case VALUE_ORDREJREASON_EXCHANGE_CLOSED:
    case VALUE_ORDREJREASON_ORDER_EXCEEDS_LIMIT:
    case VALUE_ORDREJREASON_TOO_LATE_TO_ENTER:
    case VALUE_ORDREJREASON_UNKNOWN_ORDER:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_unlisted);
        break;
    }
}

/* ExecType (150) */
static void
add_exectype_field(fix_message *message, const fix_field *field)
{
    if (!add_character(message, hf_iexequities_orderentry_exectype, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_EXECTYPE_NEW:
    case VALUE_EXECTYPE_PARTIAL_FILL:
    case VALUE_EXECTYPE_FILL:
    case VALUE_EXECTYPE_CANCELED:
    case VALUE_EXECTYPE_REPLACE:
    case VALUE_EXECTYPE_PENDING_CANCEL:
    case VALUE_EXECTYPE_REJECTED:
    case VALUE_EXECTYPE_PENDING_NEW:
    case VALUE_EXECTYPE_RESTATED:
    case VALUE_EXECTYPE_PENDING_REPLACE:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_unlisted);
        break;
    }
}

/* SessionRejectReason (373) */
static void
add_sessionrejectreason_field(fix_message *message, const fix_field *field)
{
    if (!add_signed(message, hf_iexequities_orderentry_sessionrejectreason, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_SESSIONREJECTREASON_INVALID_TAG_NUMBER:
    case VALUE_SESSIONREJECTREASON_REQUIRED_TAG_MISSING:
    case VALUE_SESSIONREJECTREASON_TAG_NOT_DEFINED_FOR_THIS_MESSAGE_TYPE:
    case VALUE_SESSIONREJECTREASON_UNDEFINED_TAG:
    case VALUE_SESSIONREJECTREASON_TAG_SPECIFIED_WITHOUT_A_VALUE:
    case VALUE_SESSIONREJECTREASON_VALUE_IS_INCORRECT_FOR_THIS_TAG:
    case VALUE_SESSIONREJECTREASON_INCORRECT_DATA_FORMAT_FOR_VALUE:
    case VALUE_SESSIONREJECTREASON_DECRYPTION_PROBLEM:
    case VALUE_SESSIONREJECTREASON_SIGNATURE_PROBLEM:
    case VALUE_SESSIONREJECTREASON_COMPID_PROBLEM:
    case VALUE_SESSIONREJECTREASON_SENDINGTIME_ACCURACY_PROBLEM:
    case VALUE_SESSIONREJECTREASON_INVALID_MSGTYPE:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_unlisted);
        break;
    }
}

/* ExecRestatementReason (378) */
static void
add_execrestatementreason_field(fix_message *message, const fix_field *field)
{
    if (!add_signed(message, hf_iexequities_orderentry_execrestatementreason, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_EXECRESTATEMENTREASON_REPRICING_OF_ORDER:
    case VALUE_EXECRESTATEMENTREASON_STATE_CHANGE:
    case VALUE_EXECRESTATEMENTREASON_MEORDERID_UPDATE:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_unlisted);
        break;
    }
}

/* BusinessRejectReason (380) */
static void
add_businessrejectreason_field(fix_message *message, const fix_field *field)
{
    if (!add_signed(message, hf_iexequities_orderentry_businessrejectreason, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_BUSINESSREJECTREASON_UNSUPPORTED_MESSAGE_TYPE:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_unlisted);
        break;
    }
}

/* CxlRejResponseTo (434) */
static void
add_cxlrejresponseto_field(fix_message *message, const fix_field *field)
{
    if (!add_character(message, hf_iexequities_orderentry_cxlrejresponseto, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_CXLREJRESPONSETO_ORDER_CANCEL_REQUEST:
    case VALUE_CXLREJRESPONSETO_ORDER_CANCEL_REPLACE_REQUEST:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_unlisted);
        break;
    }
}

/* LastLiquidityInd (851) */
static void
add_lastliquidityind_field(fix_message *message, const fix_field *field)
{
    if (!add_signed(message, hf_iexequities_orderentry_lastliquidityind, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_LASTLIQUIDITYIND_ADDED_LIQUIDITY:
    case VALUE_LASTLIQUIDITYIND_REMOVED_LIQUIDITY:
    case VALUE_LASTLIQUIDITYIND_ROUTED:
    case VALUE_LASTLIQUIDITYIND_AUCTION:
    case VALUE_LASTLIQUIDITYIND_REMOVED_LIQUIDITY_ON_RECHECK:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_unlisted);
        break;
    }
}

/* DisplayInst (9140) */
static void
add_displayinst_field(fix_message *message, const fix_field *field)
{
    if (!add_character(message, hf_iexequities_orderentry_displayinst, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_DISPLAYINST_NONE:
    case VALUE_DISPLAYINST_POST_ONLY:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_unlisted);
        break;
    }
}

/* RoutingInst (9303) */
static void
add_routinginst_field(fix_message *message, const fix_field *field)
{
    if (!add_character(message, hf_iexequities_orderentry_routinginst, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_ROUTINGINST_NONE:
    case VALUE_ROUTINGINST_TRADE_NOW:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_unlisted);
        break;
    }
}

/* ExtendedExecInst (9416) */
static void
add_extendedexecinst_field(fix_message *message, const fix_field *field)
{
    if (!add_character(message, hf_iexequities_orderentry_extendedexecinst, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_EXTENDEDEXECINST_FIXED_MIDPOINT_PEG:
    case VALUE_EXTENDEDEXECINST_RETAIL:
    case VALUE_EXTENDEDEXECINST_RETAIL_LIQUIDITY_PROVIDER:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_unlisted);
        break;
    }
}

/* MinQtyInstruction (9500) */
static void
add_minqtyinstruction_field(fix_message *message, const fix_field *field)
{
    if (!add_character(message, hf_iexequities_orderentry_minqtyinstruction, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_MINQTYINSTRUCTION_A:
    case VALUE_MINQTYINSTRUCTION_COMPOSITE:
    case VALUE_MINQTYINSTRUCTION_M:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_unlisted);
        break;
    }
}

/* CancelInsteadOfSlide (20003) */
static void
add_cancelinsteadofslide_field(fix_message *message, const fix_field *field)
{
    if (!add_signed(message, hf_iexequities_orderentry_cancelinsteadofslide, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_CANCELINSTEADOFSLIDE_SLIDE:
    case VALUE_CANCELINSTEADOFSLIDE_CANCEL_ORDER_INSTEAD_OF_SLIDE:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_unlisted);
        break;
    }
}

/* CxlPxBack (20050) */
static void
add_cxlpxback_field(fix_message *message, const fix_field *field)
{
    if (!add_character(message, hf_iexequities_orderentry_cxlpxback, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_CXLPXBACK_CANCEL_ORDER:
    case VALUE_CXLPXBACK_NO_ACTION:
    case VALUE_CXLPXBACK_U:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_unlisted);
        break;
    }
}

/* RestateOnEntry (20051) */
static void
add_restateonentry_field(fix_message *message, const fix_field *field)
{
    if (!add_signed(message, hf_iexequities_orderentry_restateonentry, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_RESTATEONENTRY_NO_RESTATE:
    case VALUE_RESTATEONENTRY_RESTATE:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_unlisted);
        break;
    }
}

/* SigVersion (20067) */
static void
add_sigversion_field(fix_message *message, const fix_field *field)
{
    if (!add_signed(message, hf_iexequities_orderentry_sigversion, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_SIGVERSION_SIGNAL_V7:
    case VALUE_SIGVERSION_ULTRA_PASSIVE:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_unlisted);
        break;
    }
}

/* STPReason (21004) */
static void
add_stpreason_field(fix_message *message, const fix_field *field)
{
    if (!add_character(message, hf_iexequities_orderentry_stpreason, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_STPREASON_CANCEL_BOTH:
    case VALUE_STPREASON_D:
    case VALUE_STPREASON_CANCEL_NEWEST:
    case VALUE_STPREASON_CANCEL_OLDEST:
    case VALUE_STPREASON_CANCEL_SMALLER:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_value_unlisted);
        break;
    }
}

/* Show a field its message does not have, as it was sent */
static void
add_undefined(fix_message *message, const fix_field *field)
{
    const char *value = (const char *)tvb_get_string_enc(message->pinfo->pool, message->tvb, field->value, field->length, ENC_UTF_8);

    message->number = 0;
    message->field = proto_tree_add_string_format(message->tree, hf_iexequities_orderentry_undefined_field, message->tvb, field->start, field->next - field->start,
        value, "Undefined (%u): %s", field->tag, value);

    expert_add_info(message->pinfo, message->field, &ei_iexequities_orderentry_field_undefined);
}

/* Name the message and add its MsgType, returning the offset past it */
static int
start_message(fix_message *message, int offset, const char *name)
{
    fix_field field;

    col_append_sep_str(message->pinfo->cinfo, COL_INFO, NULL, name);
    proto_item_append_text(message->item, ", %s", name);

    if (!read_field(message, offset, &field) || field.tag != TAG_MSGTYPE) {
        return offset;
    }

    add_text(message, hf_iexequities_orderentry_msgtype, &field);
    proto_item_append_text(message->field, " (%s)", name);

    return field.next;
}

/* Header of a message the Client sends */
static int
dissect_client_header(fix_message *message, int offset, const char *name)
{
    enum {
        SEEN_SENDERCOMPID,
        SEEN_TARGETCOMPID,
        SEEN_MSGSEQNUM,
        SEEN_SENDINGTIME,
        SEEN_ONBEHALFOFCOMPID,
        SEEN_DELIVERTOCOMPID,
        SEEN_POSSDUPFLAG,
        SEEN_POSSRESEND,
        SEEN_ORIGSENDINGTIME
    };
    uint64_t seen[1] = { 0 };
    fix_field field;
    bool more = true;

    offset = start_message(message, offset, name);

    while (more && next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_SENDERCOMPID:
            add_text(message, hf_iexequities_orderentry_sendercompid, &field);
            mark_field(message, seen, SEEN_SENDERCOMPID);
            break;
        case TAG_TARGETCOMPID:
            add_text(message, hf_iexequities_orderentry_targetcompid, &field);
            mark_field(message, seen, SEEN_TARGETCOMPID);
            break;
        case TAG_MSGSEQNUM:
            add_unsigned(message, hf_iexequities_orderentry_msgseqnum, &field);
            message->sequence = message->number;
            message->sequence_item = message->field;
            mark_field(message, seen, SEEN_MSGSEQNUM);
            break;
        case TAG_SENDINGTIME:
            add_timestamp(message, hf_iexequities_orderentry_sendingtime, &field);
            mark_field(message, seen, SEEN_SENDINGTIME);
            break;
        case TAG_ONBEHALFOFCOMPID:
            add_text(message, hf_iexequities_orderentry_onbehalfofcompid, &field);
            mark_field(message, seen, SEEN_ONBEHALFOFCOMPID);
            break;
        case TAG_DELIVERTOCOMPID:
            add_text(message, hf_iexequities_orderentry_delivertocompid, &field);
            mark_field(message, seen, SEEN_DELIVERTOCOMPID);
            break;
        case TAG_POSSDUPFLAG:
            add_boolean(message, hf_iexequities_orderentry_possdupflag, &field);
            message->duplicate = message->number != 0;
            mark_field(message, seen, SEEN_POSSDUPFLAG);
            break;
        case TAG_POSSRESEND:
            add_boolean(message, hf_iexequities_orderentry_possresend, &field);
            mark_field(message, seen, SEEN_POSSRESEND);
            break;
        case TAG_ORIGSENDINGTIME:
            add_timestamp(message, hf_iexequities_orderentry_origsendingtime, &field);
            mark_field(message, seen, SEEN_ORIGSENDINGTIME);
            break;
        default:
            offset = field.start;
            more = false;
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_SENDERCOMPID) |
        SEEN_BIT(SEEN_TARGETCOMPID) |
        SEEN_BIT(SEEN_MSGSEQNUM) |
        SEEN_BIT(SEEN_SENDINGTIME);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_SENDERCOMPID)) {
            add_missing(message, message->item, hf_iexequities_orderentry_sendercompid);
        }
        if (!is_seen(seen, SEEN_TARGETCOMPID)) {
            add_missing(message, message->item, hf_iexequities_orderentry_targetcompid);
        }
        if (!is_seen(seen, SEEN_MSGSEQNUM)) {
            add_missing(message, message->item, hf_iexequities_orderentry_msgseqnum);
        }
        if (!is_seen(seen, SEEN_SENDINGTIME)) {
            add_missing(message, message->item, hf_iexequities_orderentry_sendingtime);
        }
    }

    return offset;
}

/* Header of a message the Exchange sends */
static int
dissect_exchange_header(fix_message *message, int offset, const char *name)
{
    enum {
        SEEN_SENDERCOMPID,
        SEEN_TARGETCOMPID,
        SEEN_MSGSEQNUM,
        SEEN_SENDINGTIME,
        SEEN_ONBEHALFOFCOMPID,
        SEEN_DELIVERTOCOMPID,
        SEEN_POSSDUPFLAG,
        SEEN_POSSRESEND,
        SEEN_ORIGSENDINGTIME
    };
    uint64_t seen[1] = { 0 };
    fix_field field;
    bool more = true;

    offset = start_message(message, offset, name);

    while (more && next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_SENDERCOMPID:
            add_text(message, hf_iexequities_orderentry_sendercompid, &field);
            mark_field(message, seen, SEEN_SENDERCOMPID);
            break;
        case TAG_TARGETCOMPID:
            add_text(message, hf_iexequities_orderentry_targetcompid, &field);
            mark_field(message, seen, SEEN_TARGETCOMPID);
            break;
        case TAG_MSGSEQNUM:
            add_unsigned(message, hf_iexequities_orderentry_msgseqnum, &field);
            message->sequence = message->number;
            message->sequence_item = message->field;
            mark_field(message, seen, SEEN_MSGSEQNUM);
            break;
        case TAG_SENDINGTIME:
            add_timestamp(message, hf_iexequities_orderentry_sendingtime, &field);
            mark_field(message, seen, SEEN_SENDINGTIME);
            break;
        case TAG_ONBEHALFOFCOMPID:
            add_text(message, hf_iexequities_orderentry_onbehalfofcompid, &field);
            mark_field(message, seen, SEEN_ONBEHALFOFCOMPID);
            break;
        case TAG_DELIVERTOCOMPID:
            add_text(message, hf_iexequities_orderentry_delivertocompid, &field);
            mark_field(message, seen, SEEN_DELIVERTOCOMPID);
            break;
        case TAG_POSSDUPFLAG:
            add_boolean(message, hf_iexequities_orderentry_possdupflag, &field);
            message->duplicate = message->number != 0;
            mark_field(message, seen, SEEN_POSSDUPFLAG);
            break;
        case TAG_POSSRESEND:
            add_boolean(message, hf_iexequities_orderentry_possresend, &field);
            mark_field(message, seen, SEEN_POSSRESEND);
            break;
        case TAG_ORIGSENDINGTIME:
            add_timestamp(message, hf_iexequities_orderentry_origsendingtime, &field);
            mark_field(message, seen, SEEN_ORIGSENDINGTIME);
            break;
        default:
            offset = field.start;
            more = false;
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_SENDERCOMPID) |
        SEEN_BIT(SEEN_TARGETCOMPID) |
        SEEN_BIT(SEEN_MSGSEQNUM) |
        SEEN_BIT(SEEN_SENDINGTIME);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_SENDERCOMPID)) {
            add_missing(message, message->item, hf_iexequities_orderentry_sendercompid);
        }
        if (!is_seen(seen, SEEN_TARGETCOMPID)) {
            add_missing(message, message->item, hf_iexequities_orderentry_targetcompid);
        }
        if (!is_seen(seen, SEEN_MSGSEQNUM)) {
            add_missing(message, message->item, hf_iexequities_orderentry_msgseqnum);
        }
        if (!is_seen(seen, SEEN_SENDINGTIME)) {
            add_missing(message, message->item, hf_iexequities_orderentry_sendingtime);
        }
    }

    return offset;
}

/* Logon (A), sent by the Client */
static void
dissect_client_logon(fix_message *message, int offset)
{
    enum {
        SEEN_HEARTBTINT
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_client_header(message, offset, "Logon");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_HEARTBTINT:
            add_signed(message, hf_iexequities_orderentry_heartbtint, &field);
            mark_field(message, seen, SEEN_HEARTBTINT);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_HEARTBTINT);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_HEARTBTINT)) {
            add_missing(message, message->item, hf_iexequities_orderentry_heartbtint);
        }
    }
}

/* Heartbeat (0), sent by the Client */
static void
dissect_client_heartbeat(fix_message *message, int offset)
{
    enum {
        SEEN_TESTREQID
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_client_header(message, offset, "Heartbeat");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_TESTREQID:
            add_text(message, hf_iexequities_orderentry_testreqid, &field);
            mark_field(message, seen, SEEN_TESTREQID);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }
}

/* TestRequest (1), sent by the Client */
static void
dissect_client_testrequest(fix_message *message, int offset)
{
    enum {
        SEEN_TESTREQID
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_client_header(message, offset, "TestRequest");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_TESTREQID:
            add_text(message, hf_iexequities_orderentry_testreqid, &field);
            mark_field(message, seen, SEEN_TESTREQID);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }
}

/* ResendRequest (2), sent by the Client */
static void
dissect_client_resendrequest(fix_message *message, int offset)
{
    enum {
        SEEN_BEGINSEQNO,
        SEEN_ENDSEQNO
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_client_header(message, offset, "ResendRequest");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_BEGINSEQNO:
            add_unsigned(message, hf_iexequities_orderentry_beginseqno, &field);
            mark_field(message, seen, SEEN_BEGINSEQNO);
            break;
        case TAG_ENDSEQNO:
            add_unsigned(message, hf_iexequities_orderentry_endseqno, &field);
            mark_field(message, seen, SEEN_ENDSEQNO);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_BEGINSEQNO) |
        SEEN_BIT(SEEN_ENDSEQNO);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_BEGINSEQNO)) {
            add_missing(message, message->item, hf_iexequities_orderentry_beginseqno);
        }
        if (!is_seen(seen, SEEN_ENDSEQNO)) {
            add_missing(message, message->item, hf_iexequities_orderentry_endseqno);
        }
    }
}

/* Reject (3), sent by the Client */
static void
dissect_client_reject(fix_message *message, int offset)
{
    enum {
        SEEN_REFSEQNUM,
        SEEN_SESSIONREJECTREASON,
        SEEN_TEXT
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_client_header(message, offset, "Reject");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_REFSEQNUM:
            add_unsigned(message, hf_iexequities_orderentry_refseqnum, &field);
            mark_field(message, seen, SEEN_REFSEQNUM);
            break;
        case TAG_SESSIONREJECTREASON:
            add_sessionrejectreason_field(message, &field);
            mark_field(message, seen, SEEN_SESSIONREJECTREASON);
            break;
        case TAG_TEXT:
            add_text(message, hf_iexequities_orderentry_text, &field);
            mark_field(message, seen, SEEN_TEXT);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_REFSEQNUM);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_REFSEQNUM)) {
            add_missing(message, message->item, hf_iexequities_orderentry_refseqnum);
        }
    }
}

/* SequenceReset (4), sent by the Client */
static void
dissect_client_sequencereset(fix_message *message, int offset)
{
    enum {
        SEEN_NEWSEQNO,
        SEEN_GAPFILLFLAG
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_client_header(message, offset, "SequenceReset");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_NEWSEQNO:
            add_unsigned(message, hf_iexequities_orderentry_newseqno, &field);
            message->new_sequence = message->number;
            mark_field(message, seen, SEEN_NEWSEQNO);
            break;
        case TAG_GAPFILLFLAG:
            add_boolean(message, hf_iexequities_orderentry_gapfillflag, &field);
            message->gap_fill = message->number != 0;
            mark_field(message, seen, SEEN_GAPFILLFLAG);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_NEWSEQNO);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_NEWSEQNO)) {
            add_missing(message, message->item, hf_iexequities_orderentry_newseqno);
        }
    }
}

/* Logout (5), sent by the Client */
static void
dissect_client_logout(fix_message *message, int offset)
{
    enum {
        SEEN_TEXT
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_client_header(message, offset, "Logout");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_TEXT:
            add_text(message, hf_iexequities_orderentry_text, &field);
            mark_field(message, seen, SEEN_TEXT);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }
}

/* NewOrderSingle (D), sent by the Client */
static void
dissect_client_newordersingle(fix_message *message, int offset)
{
    enum {
        SEEN_CLORDID,
        SEEN_EXECINST,
        SEEN_HANDLINST,
        SEEN_ORDERQTY,
        SEEN_ORDTYPE,
        SEEN_PRICE,
        SEEN_ORDERCAPACITY,
        SEEN_SIDE,
        SEEN_SYMBOL,
        SEEN_TIMEINFORCE,
        SEEN_TRANSACTTIME,
        SEEN_ACCOUNT,
        SEEN_TEXT,
        SEEN_SYMBOLSFX,
        SEEN_MINQTY,
        SEEN_MAXFLOOR,
        SEEN_LOCATEREQD,
        SEEN_EXPIRETIME,
        SEEN_PEGDIFFERENCE,
        SEEN_ANTIINTERNALIZATIONQUALIFIERSAIQID,
        SEEN_DISPLAYRANGE,
        SEEN_INVESTORID,
        SEEN_DISPLAYINST,
        SEEN_ROUTINGINST,
        SEEN_EXTENDEDEXECINST,
        SEEN_MINQTYINSTRUCTION,
        SEEN_CANCELINSTEADOFSLIDE,
        SEEN_CXLPXBACK,
        SEEN_RESTATEONENTRY,
        SEEN_SIGVERSION
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_client_header(message, offset, "NewOrderSingle");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_CLORDID:
            add_text(message, hf_iexequities_orderentry_clordid, &field);
            limit_value(message, &field, 20);
            mark_field(message, seen, SEEN_CLORDID);
            break;
        case TAG_EXECINST:
            add_execinst_field(message, &field);
            mark_field(message, seen, SEEN_EXECINST);
            break;
        case TAG_HANDLINST:
            add_character(message, hf_iexequities_orderentry_handlinst, &field);
            mark_field(message, seen, SEEN_HANDLINST);
            break;
        case TAG_ORDERQTY:
            add_decimal(message, hf_iexequities_orderentry_orderqty, &field);
            mark_field(message, seen, SEEN_ORDERQTY);
            break;
        case TAG_ORDTYPE:
            add_ordtype_field(message, &field);
            mark_field(message, seen, SEEN_ORDTYPE);
            break;
        case TAG_PRICE:
            add_decimal(message, hf_iexequities_orderentry_price, &field);
            mark_field(message, seen, SEEN_PRICE);
            break;
        case TAG_ORDERCAPACITY:
            add_ordercapacity_field(message, &field);
            mark_field(message, seen, SEEN_ORDERCAPACITY);
            break;
        case TAG_SIDE:
            add_side_field(message, &field);
            mark_field(message, seen, SEEN_SIDE);
            break;
        case TAG_SYMBOL:
            add_text(message, hf_iexequities_orderentry_symbol, &field);
            mark_field(message, seen, SEEN_SYMBOL);
            break;
        case TAG_TIMEINFORCE:
            add_timeinforce_field(message, &field);
            mark_field(message, seen, SEEN_TIMEINFORCE);
            break;
        case TAG_TRANSACTTIME:
            add_timestamp(message, hf_iexequities_orderentry_transacttime, &field);
            mark_field(message, seen, SEEN_TRANSACTTIME);
            break;
        case TAG_ACCOUNT:
            add_text(message, hf_iexequities_orderentry_account, &field);
            limit_value(message, &field, 16);
            mark_field(message, seen, SEEN_ACCOUNT);
            break;
        case TAG_TEXT:
            add_text(message, hf_iexequities_orderentry_text, &field);
            mark_field(message, seen, SEEN_TEXT);
            break;
        case TAG_SYMBOLSFX:
            add_text(message, hf_iexequities_orderentry_symbolsfx, &field);
            mark_field(message, seen, SEEN_SYMBOLSFX);
            break;
        case TAG_MINQTY:
            add_decimal(message, hf_iexequities_orderentry_minqty, &field);
            mark_field(message, seen, SEEN_MINQTY);
            break;
        case TAG_MAXFLOOR:
            add_decimal(message, hf_iexequities_orderentry_maxfloor, &field);
            mark_field(message, seen, SEEN_MAXFLOOR);
            break;
        case TAG_LOCATEREQD:
            add_boolean(message, hf_iexequities_orderentry_locatereqd, &field);
            mark_field(message, seen, SEEN_LOCATEREQD);
            break;
        case TAG_EXPIRETIME:
            add_timestamp(message, hf_iexequities_orderentry_expiretime, &field);
            mark_field(message, seen, SEEN_EXPIRETIME);
            break;
        case TAG_PEGDIFFERENCE:
            add_decimal(message, hf_iexequities_orderentry_pegdifference, &field);
            mark_field(message, seen, SEEN_PEGDIFFERENCE);
            break;
        case TAG_ANTIINTERNALIZATIONQUALIFIERSAIQID:
            add_text(message, hf_iexequities_orderentry_antiinternalizationqualifiersaiqid, &field);
            mark_field(message, seen, SEEN_ANTIINTERNALIZATIONQUALIFIERSAIQID);
            break;
        case TAG_DISPLAYRANGE:
            add_decimal(message, hf_iexequities_orderentry_displayrange, &field);
            mark_field(message, seen, SEEN_DISPLAYRANGE);
            break;
        case TAG_INVESTORID:
            add_text(message, hf_iexequities_orderentry_investorid, &field);
            mark_field(message, seen, SEEN_INVESTORID);
            break;
        case TAG_DISPLAYINST:
            add_displayinst_field(message, &field);
            mark_field(message, seen, SEEN_DISPLAYINST);
            break;
        case TAG_ROUTINGINST:
            add_routinginst_field(message, &field);
            mark_field(message, seen, SEEN_ROUTINGINST);
            break;
        case TAG_EXTENDEDEXECINST:
            add_extendedexecinst_field(message, &field);
            mark_field(message, seen, SEEN_EXTENDEDEXECINST);
            break;
        case TAG_MINQTYINSTRUCTION:
            add_minqtyinstruction_field(message, &field);
            mark_field(message, seen, SEEN_MINQTYINSTRUCTION);
            break;
        case TAG_CANCELINSTEADOFSLIDE:
            add_cancelinsteadofslide_field(message, &field);
            mark_field(message, seen, SEEN_CANCELINSTEADOFSLIDE);
            break;
        case TAG_CXLPXBACK:
            add_cxlpxback_field(message, &field);
            mark_field(message, seen, SEEN_CXLPXBACK);
            break;
        case TAG_RESTATEONENTRY:
            add_restateonentry_field(message, &field);
            mark_field(message, seen, SEEN_RESTATEONENTRY);
            break;
        case TAG_SIGVERSION:
            add_sigversion_field(message, &field);
            mark_field(message, seen, SEEN_SIGVERSION);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_CLORDID) |
        SEEN_BIT(SEEN_ORDERQTY) |
        SEEN_BIT(SEEN_ORDTYPE) |
        SEEN_BIT(SEEN_SIDE) |
        SEEN_BIT(SEEN_SYMBOL) |
        SEEN_BIT(SEEN_TRANSACTTIME);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_CLORDID)) {
            add_missing(message, message->item, hf_iexequities_orderentry_clordid);
        }
        if (!is_seen(seen, SEEN_ORDERQTY)) {
            add_missing(message, message->item, hf_iexequities_orderentry_orderqty);
        }
        if (!is_seen(seen, SEEN_ORDTYPE)) {
            add_missing(message, message->item, hf_iexequities_orderentry_ordtype);
        }
        if (!is_seen(seen, SEEN_SIDE)) {
            add_missing(message, message->item, hf_iexequities_orderentry_side);
        }
        if (!is_seen(seen, SEEN_SYMBOL)) {
            add_missing(message, message->item, hf_iexequities_orderentry_symbol);
        }
        if (!is_seen(seen, SEEN_TRANSACTTIME)) {
            add_missing(message, message->item, hf_iexequities_orderentry_transacttime);
        }
    }
}

/* OrderCancelRequest (F), sent by the Client */
static void
dissect_client_ordercancelrequest(fix_message *message, int offset)
{
    enum {
        SEEN_CLORDID,
        SEEN_ORDERQTY,
        SEEN_ORIGCLORDID,
        SEEN_SIDE,
        SEEN_SYMBOL,
        SEEN_TRANSACTTIME,
        SEEN_SYMBOLSFX
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_client_header(message, offset, "OrderCancelRequest");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_CLORDID:
            add_text(message, hf_iexequities_orderentry_clordid, &field);
            limit_value(message, &field, 20);
            mark_field(message, seen, SEEN_CLORDID);
            break;
        case TAG_ORDERQTY:
            add_decimal(message, hf_iexequities_orderentry_orderqty, &field);
            mark_field(message, seen, SEEN_ORDERQTY);
            break;
        case TAG_ORIGCLORDID:
            add_text(message, hf_iexequities_orderentry_origclordid, &field);
            limit_value(message, &field, 20);
            mark_field(message, seen, SEEN_ORIGCLORDID);
            break;
        case TAG_SIDE:
            add_side_field(message, &field);
            mark_field(message, seen, SEEN_SIDE);
            break;
        case TAG_SYMBOL:
            add_text(message, hf_iexequities_orderentry_symbol, &field);
            mark_field(message, seen, SEEN_SYMBOL);
            break;
        case TAG_TRANSACTTIME:
            add_timestamp(message, hf_iexequities_orderentry_transacttime, &field);
            mark_field(message, seen, SEEN_TRANSACTTIME);
            break;
        case TAG_SYMBOLSFX:
            add_text(message, hf_iexequities_orderentry_symbolsfx, &field);
            mark_field(message, seen, SEEN_SYMBOLSFX);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_CLORDID) |
        SEEN_BIT(SEEN_ORDERQTY) |
        SEEN_BIT(SEEN_ORIGCLORDID) |
        SEEN_BIT(SEEN_SIDE) |
        SEEN_BIT(SEEN_SYMBOL) |
        SEEN_BIT(SEEN_TRANSACTTIME);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_CLORDID)) {
            add_missing(message, message->item, hf_iexequities_orderentry_clordid);
        }
        if (!is_seen(seen, SEEN_ORDERQTY)) {
            add_missing(message, message->item, hf_iexequities_orderentry_orderqty);
        }
        if (!is_seen(seen, SEEN_ORIGCLORDID)) {
            add_missing(message, message->item, hf_iexequities_orderentry_origclordid);
        }
        if (!is_seen(seen, SEEN_SIDE)) {
            add_missing(message, message->item, hf_iexequities_orderentry_side);
        }
        if (!is_seen(seen, SEEN_SYMBOL)) {
            add_missing(message, message->item, hf_iexequities_orderentry_symbol);
        }
        if (!is_seen(seen, SEEN_TRANSACTTIME)) {
            add_missing(message, message->item, hf_iexequities_orderentry_transacttime);
        }
    }
}

/* OrderCancelReplaceRequest (G), sent by the Client */
static void
dissect_client_ordercancelreplacerequest(fix_message *message, int offset)
{
    enum {
        SEEN_CLORDID,
        SEEN_EXECINST,
        SEEN_HANDLINST,
        SEEN_ORDERQTY,
        SEEN_ORDTYPE,
        SEEN_ORIGCLORDID,
        SEEN_ORDERCAPACITY,
        SEEN_SIDE,
        SEEN_SYMBOL,
        SEEN_TIMEINFORCE,
        SEEN_TRANSACTTIME,
        SEEN_ACCOUNT,
        SEEN_PRICE,
        SEEN_SYMBOLSFX,
        SEEN_MINQTY,
        SEEN_EXTENDEDEXECINST,
        SEEN_PEGDIFFERENCE
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_client_header(message, offset, "OrderCancelReplaceRequest");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_CLORDID:
            add_text(message, hf_iexequities_orderentry_clordid, &field);
            limit_value(message, &field, 20);
            mark_field(message, seen, SEEN_CLORDID);
            break;
        case TAG_EXECINST:
            add_execinst_field(message, &field);
            mark_field(message, seen, SEEN_EXECINST);
            break;
        case TAG_HANDLINST:
            add_character(message, hf_iexequities_orderentry_handlinst, &field);
            mark_field(message, seen, SEEN_HANDLINST);
            break;
        case TAG_ORDERQTY:
            add_decimal(message, hf_iexequities_orderentry_orderqty, &field);
            mark_field(message, seen, SEEN_ORDERQTY);
            break;
        case TAG_ORDTYPE:
            add_ordtype_field(message, &field);
            mark_field(message, seen, SEEN_ORDTYPE);
            break;
        case TAG_ORIGCLORDID:
            add_text(message, hf_iexequities_orderentry_origclordid, &field);
            limit_value(message, &field, 20);
            mark_field(message, seen, SEEN_ORIGCLORDID);
            break;
        case TAG_ORDERCAPACITY:
            add_ordercapacity_field(message, &field);
            mark_field(message, seen, SEEN_ORDERCAPACITY);
            break;
        case TAG_SIDE:
            add_side_field(message, &field);
            mark_field(message, seen, SEEN_SIDE);
            break;
        case TAG_SYMBOL:
            add_text(message, hf_iexequities_orderentry_symbol, &field);
            mark_field(message, seen, SEEN_SYMBOL);
            break;
        case TAG_TIMEINFORCE:
            add_timeinforce_field(message, &field);
            mark_field(message, seen, SEEN_TIMEINFORCE);
            break;
        case TAG_TRANSACTTIME:
            add_timestamp(message, hf_iexequities_orderentry_transacttime, &field);
            mark_field(message, seen, SEEN_TRANSACTTIME);
            break;
        case TAG_ACCOUNT:
            add_text(message, hf_iexequities_orderentry_account, &field);
            limit_value(message, &field, 16);
            mark_field(message, seen, SEEN_ACCOUNT);
            break;
        case TAG_PRICE:
            add_decimal(message, hf_iexequities_orderentry_price, &field);
            mark_field(message, seen, SEEN_PRICE);
            break;
        case TAG_SYMBOLSFX:
            add_text(message, hf_iexequities_orderentry_symbolsfx, &field);
            mark_field(message, seen, SEEN_SYMBOLSFX);
            break;
        case TAG_MINQTY:
            add_decimal(message, hf_iexequities_orderentry_minqty, &field);
            mark_field(message, seen, SEEN_MINQTY);
            break;
        case TAG_EXTENDEDEXECINST:
            add_extendedexecinst_field(message, &field);
            mark_field(message, seen, SEEN_EXTENDEDEXECINST);
            break;
        case TAG_PEGDIFFERENCE:
            add_decimal(message, hf_iexequities_orderentry_pegdifference, &field);
            mark_field(message, seen, SEEN_PEGDIFFERENCE);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_CLORDID) |
        SEEN_BIT(SEEN_ORDERQTY) |
        SEEN_BIT(SEEN_ORDTYPE) |
        SEEN_BIT(SEEN_ORIGCLORDID) |
        SEEN_BIT(SEEN_SIDE) |
        SEEN_BIT(SEEN_SYMBOL) |
        SEEN_BIT(SEEN_TRANSACTTIME);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_CLORDID)) {
            add_missing(message, message->item, hf_iexequities_orderentry_clordid);
        }
        if (!is_seen(seen, SEEN_ORDERQTY)) {
            add_missing(message, message->item, hf_iexequities_orderentry_orderqty);
        }
        if (!is_seen(seen, SEEN_ORDTYPE)) {
            add_missing(message, message->item, hf_iexequities_orderentry_ordtype);
        }
        if (!is_seen(seen, SEEN_ORIGCLORDID)) {
            add_missing(message, message->item, hf_iexequities_orderentry_origclordid);
        }
        if (!is_seen(seen, SEEN_SIDE)) {
            add_missing(message, message->item, hf_iexequities_orderentry_side);
        }
        if (!is_seen(seen, SEEN_SYMBOL)) {
            add_missing(message, message->item, hf_iexequities_orderentry_symbol);
        }
        if (!is_seen(seen, SEEN_TRANSACTTIME)) {
            add_missing(message, message->item, hf_iexequities_orderentry_transacttime);
        }
    }
}

/* Logon (A), sent by the Exchange */
static void
dissect_exchange_logon(fix_message *message, int offset)
{
    enum {
        SEEN_HEARTBTINT
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_exchange_header(message, offset, "Logon");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_HEARTBTINT:
            add_signed(message, hf_iexequities_orderentry_heartbtint, &field);
            mark_field(message, seen, SEEN_HEARTBTINT);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_HEARTBTINT);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_HEARTBTINT)) {
            add_missing(message, message->item, hf_iexequities_orderentry_heartbtint);
        }
    }
}

/* Heartbeat (0), sent by the Exchange */
static void
dissect_exchange_heartbeat(fix_message *message, int offset)
{
    enum {
        SEEN_TESTREQID
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_exchange_header(message, offset, "Heartbeat");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_TESTREQID:
            add_text(message, hf_iexequities_orderentry_testreqid, &field);
            mark_field(message, seen, SEEN_TESTREQID);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }
}

/* TestRequest (1), sent by the Exchange */
static void
dissect_exchange_testrequest(fix_message *message, int offset)
{
    enum {
        SEEN_TESTREQID
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_exchange_header(message, offset, "TestRequest");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_TESTREQID:
            add_text(message, hf_iexequities_orderentry_testreqid, &field);
            mark_field(message, seen, SEEN_TESTREQID);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }
}

/* ResendRequest (2), sent by the Exchange */
static void
dissect_exchange_resendrequest(fix_message *message, int offset)
{
    enum {
        SEEN_BEGINSEQNO,
        SEEN_ENDSEQNO
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_exchange_header(message, offset, "ResendRequest");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_BEGINSEQNO:
            add_unsigned(message, hf_iexequities_orderentry_beginseqno, &field);
            mark_field(message, seen, SEEN_BEGINSEQNO);
            break;
        case TAG_ENDSEQNO:
            add_unsigned(message, hf_iexequities_orderentry_endseqno, &field);
            mark_field(message, seen, SEEN_ENDSEQNO);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_BEGINSEQNO) |
        SEEN_BIT(SEEN_ENDSEQNO);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_BEGINSEQNO)) {
            add_missing(message, message->item, hf_iexequities_orderentry_beginseqno);
        }
        if (!is_seen(seen, SEEN_ENDSEQNO)) {
            add_missing(message, message->item, hf_iexequities_orderentry_endseqno);
        }
    }
}

/* Reject (3), sent by the Exchange */
static void
dissect_exchange_reject(fix_message *message, int offset)
{
    enum {
        SEEN_REFSEQNUM,
        SEEN_SESSIONREJECTREASON,
        SEEN_TEXT
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_exchange_header(message, offset, "Reject");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_REFSEQNUM:
            add_unsigned(message, hf_iexequities_orderentry_refseqnum, &field);
            mark_field(message, seen, SEEN_REFSEQNUM);
            break;
        case TAG_SESSIONREJECTREASON:
            add_sessionrejectreason_field(message, &field);
            mark_field(message, seen, SEEN_SESSIONREJECTREASON);
            break;
        case TAG_TEXT:
            add_text(message, hf_iexequities_orderentry_text, &field);
            mark_field(message, seen, SEEN_TEXT);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_REFSEQNUM);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_REFSEQNUM)) {
            add_missing(message, message->item, hf_iexequities_orderentry_refseqnum);
        }
    }
}

/* SequenceReset (4), sent by the Exchange */
static void
dissect_exchange_sequencereset(fix_message *message, int offset)
{
    enum {
        SEEN_NEWSEQNO,
        SEEN_GAPFILLFLAG
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_exchange_header(message, offset, "SequenceReset");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_NEWSEQNO:
            add_unsigned(message, hf_iexequities_orderentry_newseqno, &field);
            message->new_sequence = message->number;
            mark_field(message, seen, SEEN_NEWSEQNO);
            break;
        case TAG_GAPFILLFLAG:
            add_boolean(message, hf_iexequities_orderentry_gapfillflag, &field);
            message->gap_fill = message->number != 0;
            mark_field(message, seen, SEEN_GAPFILLFLAG);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_NEWSEQNO);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_NEWSEQNO)) {
            add_missing(message, message->item, hf_iexequities_orderentry_newseqno);
        }
    }
}

/* Logout (5), sent by the Exchange */
static void
dissect_exchange_logout(fix_message *message, int offset)
{
    enum {
        SEEN_TEXT
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_exchange_header(message, offset, "Logout");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_TEXT:
            add_text(message, hf_iexequities_orderentry_text, &field);
            mark_field(message, seen, SEEN_TEXT);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }
}

/* ExecutionReport (8), sent by the Exchange */
static void
dissect_exchange_executionreport(fix_message *message, int offset)
{
    enum {
        SEEN_AVGPRICE,
        SEEN_CLORDID,
        SEEN_CUMQTY,
        SEEN_EXECID,
        SEEN_EXECINST,
        SEEN_EXECREFID,
        SEEN_EXECTRANSTYPE,
        SEEN_LASTMKT,
        SEEN_ORDERID,
        SEEN_ORDERQTY,
        SEEN_ORDSTATUS,
        SEEN_ORDTYPE,
        SEEN_ORIGTIME,
        SEEN_PRICE,
        SEEN_ORDERCAPACITY,
        SEEN_SIDE,
        SEEN_SYMBOL,
        SEEN_TIMEINFORCE,
        SEEN_TRANSACTTIME,
        SEEN_CLIENTID,
        SEEN_EXPIRETIME,
        SEEN_EXECTYPE,
        SEEN_LEAVESQTY,
        SEEN_MINQTY,
        SEEN_MAXFLOOR,
        SEEN_ACCOUNT,
        SEEN_SYMBOLSFX,
        SEEN_SECONDARYORDERID,
        SEEN_ANTIINTERNALIZATIONQUALIFIERSAIQID,
        SEEN_EXTENDEDEXECINST,
        SEEN_EFFECTIVELIMITPRICE,
        SEEN_TRADELIQUIDITYINDICATOR,
        SEEN_FEECODE,
        SEEN_STPREASON,
        SEEN_MEORDERID,
        SEEN_LASTSHARES,
        SEEN_LASTPX,
        SEEN_CONTRABROKER,
        SEEN_NOCONTRABROKERS,
        SEEN_LASTLIQUIDITYIND,
        SEEN_TRDMATCHID,
        SEEN_ORIGCLORDID,
        SEEN_TEXT,
        SEEN_ORDREJREASON,
        SEEN_EXECRESTATEMENTREASON,
        SEEN_DISPLAYPRICE
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_exchange_header(message, offset, "ExecutionReport");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_AVGPRICE:
            add_decimal(message, hf_iexequities_orderentry_avgprice, &field);
            mark_field(message, seen, SEEN_AVGPRICE);
            break;
        case TAG_CLORDID:
            add_text(message, hf_iexequities_orderentry_clordid, &field);
            limit_value(message, &field, 20);
            mark_field(message, seen, SEEN_CLORDID);
            break;
        case TAG_CUMQTY:
            add_decimal(message, hf_iexequities_orderentry_cumqty, &field);
            mark_field(message, seen, SEEN_CUMQTY);
            break;
        case TAG_EXECID:
            add_text(message, hf_iexequities_orderentry_execid, &field);
            mark_field(message, seen, SEEN_EXECID);
            break;
        case TAG_EXECINST:
            add_execinst_field(message, &field);
            mark_field(message, seen, SEEN_EXECINST);
            break;
        case TAG_EXECREFID:
            add_text(message, hf_iexequities_orderentry_execrefid, &field);
            mark_field(message, seen, SEEN_EXECREFID);
            break;
        case TAG_EXECTRANSTYPE:
            add_exectranstype_field(message, &field);
            mark_field(message, seen, SEEN_EXECTRANSTYPE);
            break;
        case TAG_LASTMKT:
            add_lastmkt_field(message, &field);
            mark_field(message, seen, SEEN_LASTMKT);
            break;
        case TAG_ORDERID:
            add_text(message, hf_iexequities_orderentry_orderid, &field);
            mark_field(message, seen, SEEN_ORDERID);
            break;
        case TAG_ORDERQTY:
            add_decimal(message, hf_iexequities_orderentry_orderqty, &field);
            mark_field(message, seen, SEEN_ORDERQTY);
            break;
        case TAG_ORDSTATUS:
            add_ordstatus_field(message, &field);
            mark_field(message, seen, SEEN_ORDSTATUS);
            break;
        case TAG_ORDTYPE:
            add_ordtype_field(message, &field);
            mark_field(message, seen, SEEN_ORDTYPE);
            break;
        case TAG_ORIGTIME:
            add_timestamp(message, hf_iexequities_orderentry_origtime, &field);
            mark_field(message, seen, SEEN_ORIGTIME);
            break;
        case TAG_PRICE:
            add_decimal(message, hf_iexequities_orderentry_price, &field);
            mark_field(message, seen, SEEN_PRICE);
            break;
        case TAG_ORDERCAPACITY:
            add_ordercapacity_field(message, &field);
            mark_field(message, seen, SEEN_ORDERCAPACITY);
            break;
        case TAG_SIDE:
            add_side_field(message, &field);
            mark_field(message, seen, SEEN_SIDE);
            break;
        case TAG_SYMBOL:
            add_text(message, hf_iexequities_orderentry_symbol, &field);
            mark_field(message, seen, SEEN_SYMBOL);
            break;
        case TAG_TIMEINFORCE:
            add_timeinforce_field(message, &field);
            mark_field(message, seen, SEEN_TIMEINFORCE);
            break;
        case TAG_TRANSACTTIME:
            add_timestamp(message, hf_iexequities_orderentry_transacttime, &field);
            mark_field(message, seen, SEEN_TRANSACTTIME);
            break;
        case TAG_CLIENTID:
            add_text(message, hf_iexequities_orderentry_clientid, &field);
            mark_field(message, seen, SEEN_CLIENTID);
            break;
        case TAG_EXPIRETIME:
            add_timestamp(message, hf_iexequities_orderentry_expiretime, &field);
            mark_field(message, seen, SEEN_EXPIRETIME);
            break;
        case TAG_EXECTYPE:
            add_exectype_field(message, &field);
            mark_field(message, seen, SEEN_EXECTYPE);
            break;
        case TAG_LEAVESQTY:
            add_decimal(message, hf_iexequities_orderentry_leavesqty, &field);
            mark_field(message, seen, SEEN_LEAVESQTY);
            break;
        case TAG_MINQTY:
            add_decimal(message, hf_iexequities_orderentry_minqty, &field);
            mark_field(message, seen, SEEN_MINQTY);
            break;
        case TAG_MAXFLOOR:
            add_decimal(message, hf_iexequities_orderentry_maxfloor, &field);
            mark_field(message, seen, SEEN_MAXFLOOR);
            break;
        case TAG_ACCOUNT:
            add_text(message, hf_iexequities_orderentry_account, &field);
            limit_value(message, &field, 16);
            mark_field(message, seen, SEEN_ACCOUNT);
            break;
        case TAG_SYMBOLSFX:
            add_text(message, hf_iexequities_orderentry_symbolsfx, &field);
            mark_field(message, seen, SEEN_SYMBOLSFX);
            break;
        case TAG_SECONDARYORDERID:
            add_text(message, hf_iexequities_orderentry_secondaryorderid, &field);
            mark_field(message, seen, SEEN_SECONDARYORDERID);
            break;
        case TAG_ANTIINTERNALIZATIONQUALIFIERSAIQID:
            add_text(message, hf_iexequities_orderentry_antiinternalizationqualifiersaiqid, &field);
            mark_field(message, seen, SEEN_ANTIINTERNALIZATIONQUALIFIERSAIQID);
            break;
        case TAG_EXTENDEDEXECINST:
            add_extendedexecinst_field(message, &field);
            mark_field(message, seen, SEEN_EXTENDEDEXECINST);
            break;
        case TAG_EFFECTIVELIMITPRICE:
            add_decimal(message, hf_iexequities_orderentry_effectivelimitprice, &field);
            mark_field(message, seen, SEEN_EFFECTIVELIMITPRICE);
            break;
        case TAG_TRADELIQUIDITYINDICATOR:
            add_text(message, hf_iexequities_orderentry_tradeliquidityindicator, &field);
            mark_field(message, seen, SEEN_TRADELIQUIDITYINDICATOR);
            break;
        case TAG_FEECODE:
            add_text(message, hf_iexequities_orderentry_feecode, &field);
            mark_field(message, seen, SEEN_FEECODE);
            break;
        case TAG_STPREASON:
            add_stpreason_field(message, &field);
            mark_field(message, seen, SEEN_STPREASON);
            break;
        case TAG_MEORDERID:
            add_text(message, hf_iexequities_orderentry_meorderid, &field);
            mark_field(message, seen, SEEN_MEORDERID);
            break;
        case TAG_LASTSHARES:
            add_decimal(message, hf_iexequities_orderentry_lastshares, &field);
            mark_field(message, seen, SEEN_LASTSHARES);
            break;
        case TAG_LASTPX:
            add_decimal(message, hf_iexequities_orderentry_lastpx, &field);
            mark_field(message, seen, SEEN_LASTPX);
            break;
        case TAG_CONTRABROKER:
            add_text(message, hf_iexequities_orderentry_contrabroker, &field);
            mark_field(message, seen, SEEN_CONTRABROKER);
            break;
        case TAG_NOCONTRABROKERS:
            add_unsigned(message, hf_iexequities_orderentry_nocontrabrokers, &field);
            mark_field(message, seen, SEEN_NOCONTRABROKERS);
            break;
        case TAG_LASTLIQUIDITYIND:
            add_lastliquidityind_field(message, &field);
            mark_field(message, seen, SEEN_LASTLIQUIDITYIND);
            break;
        case TAG_TRDMATCHID:
            add_text(message, hf_iexequities_orderentry_trdmatchid, &field);
            mark_field(message, seen, SEEN_TRDMATCHID);
            break;
        case TAG_ORIGCLORDID:
            add_text(message, hf_iexequities_orderentry_origclordid, &field);
            limit_value(message, &field, 20);
            mark_field(message, seen, SEEN_ORIGCLORDID);
            break;
        case TAG_TEXT:
            add_text(message, hf_iexequities_orderentry_text, &field);
            mark_field(message, seen, SEEN_TEXT);
            break;
        case TAG_ORDREJREASON:
            add_ordrejreason_field(message, &field);
            mark_field(message, seen, SEEN_ORDREJREASON);
            break;
        case TAG_EXECRESTATEMENTREASON:
            add_execrestatementreason_field(message, &field);
            mark_field(message, seen, SEEN_EXECRESTATEMENTREASON);
            break;
        case TAG_DISPLAYPRICE:
            add_decimal(message, hf_iexequities_orderentry_displayprice, &field);
            mark_field(message, seen, SEEN_DISPLAYPRICE);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_CLORDID) |
        SEEN_BIT(SEEN_ORDERID) |
        SEEN_BIT(SEEN_ORDSTATUS) |
        SEEN_BIT(SEEN_SIDE) |
        SEEN_BIT(SEEN_SYMBOL) |
        SEEN_BIT(SEEN_TRANSACTTIME) |
        SEEN_BIT(SEEN_EXECTYPE) |
        SEEN_BIT(SEEN_LEAVESQTY);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_CLORDID)) {
            add_missing(message, message->item, hf_iexequities_orderentry_clordid);
        }
        if (!is_seen(seen, SEEN_ORDERID)) {
            add_missing(message, message->item, hf_iexequities_orderentry_orderid);
        }
        if (!is_seen(seen, SEEN_ORDSTATUS)) {
            add_missing(message, message->item, hf_iexequities_orderentry_ordstatus);
        }
        if (!is_seen(seen, SEEN_SIDE)) {
            add_missing(message, message->item, hf_iexequities_orderentry_side);
        }
        if (!is_seen(seen, SEEN_SYMBOL)) {
            add_missing(message, message->item, hf_iexequities_orderentry_symbol);
        }
        if (!is_seen(seen, SEEN_TRANSACTTIME)) {
            add_missing(message, message->item, hf_iexequities_orderentry_transacttime);
        }
        if (!is_seen(seen, SEEN_EXECTYPE)) {
            add_missing(message, message->item, hf_iexequities_orderentry_exectype);
        }
        if (!is_seen(seen, SEEN_LEAVESQTY)) {
            add_missing(message, message->item, hf_iexequities_orderentry_leavesqty);
        }
    }
}

/* OrderCancelReject (9), sent by the Exchange */
static void
dissect_exchange_ordercancelreject(fix_message *message, int offset)
{
    enum {
        SEEN_CLORDID,
        SEEN_ORDERID,
        SEEN_ORDSTATUS,
        SEEN_ORIGCLORDID,
        SEEN_CXLREJREASON,
        SEEN_CXLREJRESPONSETO,
        SEEN_ACCOUNT,
        SEEN_TEXT,
        SEEN_SYMBOLSFX
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_exchange_header(message, offset, "OrderCancelReject");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_CLORDID:
            add_text(message, hf_iexequities_orderentry_clordid, &field);
            limit_value(message, &field, 20);
            mark_field(message, seen, SEEN_CLORDID);
            break;
        case TAG_ORDERID:
            add_text(message, hf_iexequities_orderentry_orderid, &field);
            mark_field(message, seen, SEEN_ORDERID);
            break;
        case TAG_ORDSTATUS:
            add_ordstatus_field(message, &field);
            mark_field(message, seen, SEEN_ORDSTATUS);
            break;
        case TAG_ORIGCLORDID:
            add_text(message, hf_iexequities_orderentry_origclordid, &field);
            limit_value(message, &field, 20);
            mark_field(message, seen, SEEN_ORIGCLORDID);
            break;
        case TAG_CXLREJREASON:
            add_cxlrejreason_field(message, &field);
            mark_field(message, seen, SEEN_CXLREJREASON);
            break;
        case TAG_CXLREJRESPONSETO:
            add_cxlrejresponseto_field(message, &field);
            mark_field(message, seen, SEEN_CXLREJRESPONSETO);
            break;
        case TAG_ACCOUNT:
            add_text(message, hf_iexequities_orderentry_account, &field);
            limit_value(message, &field, 16);
            mark_field(message, seen, SEEN_ACCOUNT);
            break;
        case TAG_TEXT:
            add_text(message, hf_iexequities_orderentry_text, &field);
            mark_field(message, seen, SEEN_TEXT);
            break;
        case TAG_SYMBOLSFX:
            add_text(message, hf_iexequities_orderentry_symbolsfx, &field);
            mark_field(message, seen, SEEN_SYMBOLSFX);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_CLORDID) |
        SEEN_BIT(SEEN_ORDERID) |
        SEEN_BIT(SEEN_ORDSTATUS) |
        SEEN_BIT(SEEN_ORIGCLORDID) |
        SEEN_BIT(SEEN_CXLREJRESPONSETO);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_CLORDID)) {
            add_missing(message, message->item, hf_iexequities_orderentry_clordid);
        }
        if (!is_seen(seen, SEEN_ORDERID)) {
            add_missing(message, message->item, hf_iexequities_orderentry_orderid);
        }
        if (!is_seen(seen, SEEN_ORDSTATUS)) {
            add_missing(message, message->item, hf_iexequities_orderentry_ordstatus);
        }
        if (!is_seen(seen, SEEN_ORIGCLORDID)) {
            add_missing(message, message->item, hf_iexequities_orderentry_origclordid);
        }
        if (!is_seen(seen, SEEN_CXLREJRESPONSETO)) {
            add_missing(message, message->item, hf_iexequities_orderentry_cxlrejresponseto);
        }
    }
}

/* IEXTradeBust (UCC), sent by the Exchange */
static void
dissect_exchange_iextradebust(fix_message *message, int offset)
{
    enum {
        SEEN_CLORDID,
        SEEN_EXECID,
        SEEN_EXECREFID,
        SEEN_EXECTRANSTYPE,
        SEEN_LASTPX,
        SEEN_LASTSHARES,
        SEEN_ORDERID,
        SEEN_ORIGTIME,
        SEEN_SIDE,
        SEEN_SYMBOL,
        SEEN_TRANSACTTIME,
        SEEN_CONTRABROKER,
        SEEN_NOCONTRABROKERS,
        SEEN_ACCOUNT,
        SEEN_SYMBOLSFX,
        SEEN_TRADELIQUIDITYINDICATOR,
        SEEN_FEECODE
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_exchange_header(message, offset, "IEXTradeBust");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_CLORDID:
            add_text(message, hf_iexequities_orderentry_clordid, &field);
            limit_value(message, &field, 20);
            mark_field(message, seen, SEEN_CLORDID);
            break;
        case TAG_EXECID:
            add_text(message, hf_iexequities_orderentry_execid, &field);
            mark_field(message, seen, SEEN_EXECID);
            break;
        case TAG_EXECREFID:
            add_text(message, hf_iexequities_orderentry_execrefid, &field);
            mark_field(message, seen, SEEN_EXECREFID);
            break;
        case TAG_EXECTRANSTYPE:
            add_exectranstype_field(message, &field);
            mark_field(message, seen, SEEN_EXECTRANSTYPE);
            break;
        case TAG_LASTPX:
            add_decimal(message, hf_iexequities_orderentry_lastpx, &field);
            mark_field(message, seen, SEEN_LASTPX);
            break;
        case TAG_LASTSHARES:
            add_decimal(message, hf_iexequities_orderentry_lastshares, &field);
            mark_field(message, seen, SEEN_LASTSHARES);
            break;
        case TAG_ORDERID:
            add_text(message, hf_iexequities_orderentry_orderid, &field);
            mark_field(message, seen, SEEN_ORDERID);
            break;
        case TAG_ORIGTIME:
            add_timestamp(message, hf_iexequities_orderentry_origtime, &field);
            mark_field(message, seen, SEEN_ORIGTIME);
            break;
        case TAG_SIDE:
            add_side_field(message, &field);
            mark_field(message, seen, SEEN_SIDE);
            break;
        case TAG_SYMBOL:
            add_text(message, hf_iexequities_orderentry_symbol, &field);
            mark_field(message, seen, SEEN_SYMBOL);
            break;
        case TAG_TRANSACTTIME:
            add_timestamp(message, hf_iexequities_orderentry_transacttime, &field);
            mark_field(message, seen, SEEN_TRANSACTTIME);
            break;
        case TAG_CONTRABROKER:
            add_text(message, hf_iexequities_orderentry_contrabroker, &field);
            mark_field(message, seen, SEEN_CONTRABROKER);
            break;
        case TAG_NOCONTRABROKERS:
            add_unsigned(message, hf_iexequities_orderentry_nocontrabrokers, &field);
            mark_field(message, seen, SEEN_NOCONTRABROKERS);
            break;
        case TAG_ACCOUNT:
            add_text(message, hf_iexequities_orderentry_account, &field);
            limit_value(message, &field, 16);
            mark_field(message, seen, SEEN_ACCOUNT);
            break;
        case TAG_SYMBOLSFX:
            add_text(message, hf_iexequities_orderentry_symbolsfx, &field);
            mark_field(message, seen, SEEN_SYMBOLSFX);
            break;
        case TAG_TRADELIQUIDITYINDICATOR:
            add_text(message, hf_iexequities_orderentry_tradeliquidityindicator, &field);
            mark_field(message, seen, SEEN_TRADELIQUIDITYINDICATOR);
            break;
        case TAG_FEECODE:
            add_text(message, hf_iexequities_orderentry_feecode, &field);
            mark_field(message, seen, SEEN_FEECODE);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_CLORDID) |
        SEEN_BIT(SEEN_EXECID) |
        SEEN_BIT(SEEN_EXECREFID) |
        SEEN_BIT(SEEN_EXECTRANSTYPE) |
        SEEN_BIT(SEEN_LASTPX) |
        SEEN_BIT(SEEN_LASTSHARES) |
        SEEN_BIT(SEEN_ORDERID) |
        SEEN_BIT(SEEN_ORIGTIME) |
        SEEN_BIT(SEEN_SIDE) |
        SEEN_BIT(SEEN_SYMBOL) |
        SEEN_BIT(SEEN_TRANSACTTIME);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_CLORDID)) {
            add_missing(message, message->item, hf_iexequities_orderentry_clordid);
        }
        if (!is_seen(seen, SEEN_EXECID)) {
            add_missing(message, message->item, hf_iexequities_orderentry_execid);
        }
        if (!is_seen(seen, SEEN_EXECREFID)) {
            add_missing(message, message->item, hf_iexequities_orderentry_execrefid);
        }
        if (!is_seen(seen, SEEN_EXECTRANSTYPE)) {
            add_missing(message, message->item, hf_iexequities_orderentry_exectranstype);
        }
        if (!is_seen(seen, SEEN_LASTPX)) {
            add_missing(message, message->item, hf_iexequities_orderentry_lastpx);
        }
        if (!is_seen(seen, SEEN_LASTSHARES)) {
            add_missing(message, message->item, hf_iexequities_orderentry_lastshares);
        }
        if (!is_seen(seen, SEEN_ORDERID)) {
            add_missing(message, message->item, hf_iexequities_orderentry_orderid);
        }
        if (!is_seen(seen, SEEN_ORIGTIME)) {
            add_missing(message, message->item, hf_iexequities_orderentry_origtime);
        }
        if (!is_seen(seen, SEEN_SIDE)) {
            add_missing(message, message->item, hf_iexequities_orderentry_side);
        }
        if (!is_seen(seen, SEEN_SYMBOL)) {
            add_missing(message, message->item, hf_iexequities_orderentry_symbol);
        }
        if (!is_seen(seen, SEEN_TRANSACTTIME)) {
            add_missing(message, message->item, hf_iexequities_orderentry_transacttime);
        }
    }
}

/* BusinessMessageReject (j), sent by the Exchange */
static void
dissect_exchange_businessmessagereject(fix_message *message, int offset)
{
    enum {
        SEEN_REFSEQNUM,
        SEEN_REFMSGTYPE,
        SEEN_BUSINESSREJECTREASON,
        SEEN_TEXT
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_exchange_header(message, offset, "BusinessMessageReject");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_REFSEQNUM:
            add_unsigned(message, hf_iexequities_orderentry_refseqnum, &field);
            mark_field(message, seen, SEEN_REFSEQNUM);
            break;
        case TAG_REFMSGTYPE:
            add_text(message, hf_iexequities_orderentry_refmsgtype, &field);
            mark_field(message, seen, SEEN_REFMSGTYPE);
            break;
        case TAG_BUSINESSREJECTREASON:
            add_businessrejectreason_field(message, &field);
            mark_field(message, seen, SEEN_BUSINESSREJECTREASON);
            break;
        case TAG_TEXT:
            add_text(message, hf_iexequities_orderentry_text, &field);
            mark_field(message, seen, SEEN_TEXT);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_REFMSGTYPE) |
        SEEN_BIT(SEEN_BUSINESSREJECTREASON);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_REFMSGTYPE)) {
            add_missing(message, message->item, hf_iexequities_orderentry_refmsgtype);
        }
        if (!is_seen(seen, SEEN_BUSINESSREJECTREASON)) {
            add_missing(message, message->item, hf_iexequities_orderentry_businessrejectreason);
        }
    }
}

/* A message the specification does not have, past its header */
static void
dissect_unknown(fix_message *message, int offset)
{
    fix_field field;

    expert_add_info(message->pinfo, message->item, &ei_iexequities_orderentry_message_unknown);

    while (next_field(message, offset, &field)) {
        offset = field.next;
        add_undefined(message, &field);
    }
}

/* Who sends a message */
typedef enum {
    SENT_BY_NONE = 0,
    SENT_BY_CLIENT = 1,
    SENT_BY_EXCHANGE = 2,
    SENT_BY_BOTH = SENT_BY_CLIENT | SENT_BY_EXCHANGE
} fix_sender;

static fix_sender
sender_of(uint64_t type)
{
    switch (type) {
    case MSGTYPE_LOGON:
    case MSGTYPE_HEARTBEAT:
    case MSGTYPE_TESTREQUEST:
    case MSGTYPE_RESENDREQUEST:
    case MSGTYPE_REJECT:
    case MSGTYPE_SEQUENCERESET:
    case MSGTYPE_LOGOUT:
        return SENT_BY_BOTH;
    case MSGTYPE_NEWORDERSINGLE:
    case MSGTYPE_ORDERCANCELREQUEST:
    case MSGTYPE_ORDERCANCELREPLACEREQUEST:
        return SENT_BY_CLIENT;
    case MSGTYPE_EXECUTIONREPORT:
    case MSGTYPE_ORDERCANCELREJECT:
    case MSGTYPE_IEXTRADEBUST:
    case MSGTYPE_BUSINESSMESSAGEREJECT:
        return SENT_BY_EXCHANGE;
    default:
        return SENT_BY_NONE;
    }
}

static void
dissect_message(fix_message *message, fix_sender sender, uint64_t type, int offset)
{
    if (sender == SENT_BY_CLIENT) {
        switch (type) {
        case MSGTYPE_LOGON: dissect_client_logon(message, offset); return;
        case MSGTYPE_HEARTBEAT: dissect_client_heartbeat(message, offset); return;
        case MSGTYPE_TESTREQUEST: dissect_client_testrequest(message, offset); return;
        case MSGTYPE_RESENDREQUEST: dissect_client_resendrequest(message, offset); return;
        case MSGTYPE_REJECT: dissect_client_reject(message, offset); return;
        case MSGTYPE_SEQUENCERESET: dissect_client_sequencereset(message, offset); return;
        case MSGTYPE_LOGOUT: dissect_client_logout(message, offset); return;
        case MSGTYPE_NEWORDERSINGLE: dissect_client_newordersingle(message, offset); return;
        case MSGTYPE_ORDERCANCELREQUEST: dissect_client_ordercancelrequest(message, offset); return;
        case MSGTYPE_ORDERCANCELREPLACEREQUEST: dissect_client_ordercancelreplacerequest(message, offset); return;
        default: dissect_unknown(message, dissect_client_header(message, offset, "Unknown")); return;
        }
    } else {
        switch (type) {
        case MSGTYPE_LOGON: dissect_exchange_logon(message, offset); return;
        case MSGTYPE_HEARTBEAT: dissect_exchange_heartbeat(message, offset); return;
        case MSGTYPE_TESTREQUEST: dissect_exchange_testrequest(message, offset); return;
        case MSGTYPE_RESENDREQUEST: dissect_exchange_resendrequest(message, offset); return;
        case MSGTYPE_REJECT: dissect_exchange_reject(message, offset); return;
        case MSGTYPE_SEQUENCERESET: dissect_exchange_sequencereset(message, offset); return;
        case MSGTYPE_LOGOUT: dissect_exchange_logout(message, offset); return;
        case MSGTYPE_EXECUTIONREPORT: dissect_exchange_executionreport(message, offset); return;
        case MSGTYPE_ORDERCANCELREJECT: dissect_exchange_ordercancelreject(message, offset); return;
        case MSGTYPE_IEXTRADEBUST: dissect_exchange_iextradebust(message, offset); return;
        case MSGTYPE_BUSINESSMESSAGEREJECT: dissect_exchange_businessmessagereject(message, offset); return;
        default: dissect_unknown(message, dissect_exchange_header(message, offset, "Unknown")); return;
        }
    }
}

/* One direction of a session */
typedef struct {
    uint64_t expected;  /* next sequence number, zero until one is seen */
    bool     restarted; /* set back to one by the other side's reset */
} fix_direction;

typedef struct {
    fix_direction directions[2];
    uint32_t      first_port; /* source port of the first message, which picks the direction */
    uint32_t      acceptor_port; /* port the Exchange sends from */
    bool          proven; /* was that port told by a connect or by a message one side sends */
} fix_session;

static fix_session *
session_for(packet_info *pinfo)
{
    conversation_t *conversation = find_or_create_conversation(pinfo);
    fix_session *session = (fix_session *)conversation_get_proto_data(conversation, proto_iexequities_orderentry);

    if (session == NULL) {
        const struct tcp_analysis *tcp = get_tcp_conversation_data_idempotent(conversation);

        session = wmem_new0(wmem_file_scope(), fix_session);
        session->first_port = pinfo->srcport;

        /* The side connected to, else the side that did not speak first, or did where the sides are swapped */
        session->proven = tcp != NULL && tcp->server_port != 0;
        session->acceptor_port = pinfo->destport;

        if (iexequities_orderentry_swap_sides) {
            session->acceptor_port = pinfo->srcport;
        }

        if (session->proven) {
            session->acceptor_port = tcp->server_port;
        }

        conversation_add_proto_data(conversation, proto_iexequities_orderentry, session);
    }

    return session;
}

/* Side at a frame's source port: by the preferences, else by its session */
static fix_sender
sender_at(const packet_info *pinfo, const fix_session *session)
{
    if (iexequities_orderentry_assume_role == ROLE_INITIATOR) {
        return SENT_BY_CLIENT;
    }

    if (iexequities_orderentry_assume_role == ROLE_ACCEPTOR) {
        return SENT_BY_EXCHANGE;
    }

    if (iexequities_orderentry_acceptor_port != 0 && pinfo->destport == iexequities_orderentry_acceptor_port) {
        return SENT_BY_CLIENT;
    }

    if (iexequities_orderentry_acceptor_port != 0 && pinfo->srcport == iexequities_orderentry_acceptor_port) {
        return SENT_BY_EXCHANGE;
    }

    if (pinfo->srcport == session->acceptor_port) {
        return SENT_BY_EXCHANGE;
    }

    return SENT_BY_CLIENT;
}

/* Who sent a message: the side that alone sends its type, else the side at its port */
static fix_sender
resolve_sender(fix_message *message, fix_session *session, uint64_t type)
{
    const fix_sender sender = sender_of(type);
    fix_sender side;
    const char *only = "Exchange";

    if (!session->proven && (sender == SENT_BY_CLIENT || sender == SENT_BY_EXCHANGE)) {
        session->acceptor_port = message->pinfo->destport;

        if (sender == SENT_BY_EXCHANGE) {
            session->acceptor_port = message->pinfo->srcport;
        }

        session->proven = true;
    }

    side = sender_at(message->pinfo, session);

    if (sender == SENT_BY_NONE || (sender & side)) {
        return side;
    }

    if (sender == SENT_BY_CLIENT) {
        only = "Client";
    }

    expert_add_info_format(message->pinfo, message->item, &ei_iexequities_orderentry_message_side, "Message is one only the %s sends", only);

    return sender;
}

typedef enum {
    SEQUENCE_EXPECTED,
    SEQUENCE_GAP,
    SEQUENCE_LOW,
    SEQUENCE_DUPLICATE,
    SEQUENCE_RESET,
    SEQUENCE_LOWERED
} fix_sequence_state;

/* What was wrong with a sequence number, kept for when its frame is read again */
typedef struct {
    fix_sequence_state state;
    uint64_t           expected;
} fix_sequence;

/* Take a message's sequence number, once and in order, as the receiver would */
static fix_sequence
take_sequence(const fix_message *message, fix_session *session)
{
    const int way = message->pinfo->srcport != session->first_port;
    fix_direction *sender = &session->directions[way];
    fix_direction *receiver = &session->directions[!way];
    fix_sequence taken = { SEQUENCE_EXPECTED, 0 };
    uint64_t next = message->sequence + 1;

    /* A logon that resets starts both ways at one, and the answer to it only says so again */
    if (message->reset) {
        sender->expected = 1;
        if (!sender->restarted) {
            receiver->expected = 1;
            receiver->restarted = true;
        }
        sender->restarted = false;
    }

    taken.expected = sender->expected;

    /* A reset without gap fill holds whatever its own number is */
    if (message->new_sequence != 0 && !message->gap_fill) {
        taken.state = SEQUENCE_RESET;

        if (message->new_sequence < sender->expected) {
            taken.state = SEQUENCE_LOWERED;
        }

        sender->expected = message->new_sequence;
        return taken;
    }

    if (message->sequence == 0) {
        return taken;
    }

    if (message->new_sequence != 0) {
        if (message->new_sequence <= message->sequence) {
            taken.state = SEQUENCE_LOWERED;
            return taken;
        }
        next = message->new_sequence;
    }

    if (sender->expected != 0 && message->sequence < sender->expected) {
        if (!message->duplicate) {
            taken.state = SEQUENCE_LOW;
            return taken;
        }

        taken.state = SEQUENCE_DUPLICATE;
        if (next > sender->expected) {
            sender->expected = next;
        }
        return taken;
    }

    if (sender->expected != 0 && message->sequence > sender->expected) {
        taken.state = SEQUENCE_GAP;
    }

    sender->expected = next;
    return taken;
}

/* Check a message's sequence number, the key its place in the stream */
static void
check_sequence(fix_message *message, fix_session *session, uint32_t key)
{
    const fix_sequence *found;
    proto_item *number = message->item;
    proto_item *expected;

    if (message->sequence_item != NULL) {
        number = message->sequence_item;
    }

    if (!PINFO_FD_VISITED(message->pinfo)) {
        const fix_sequence taken = take_sequence(message, session);

        if (taken.state != SEQUENCE_EXPECTED) {
            p_add_proto_data(wmem_file_scope(), message->pinfo, proto_iexequities_orderentry, key,
                wmem_memdup(wmem_file_scope(), &taken, sizeof(taken)));
        }
    }

    found = (const fix_sequence *)p_get_proto_data(wmem_file_scope(), message->pinfo, proto_iexequities_orderentry, key);

    if (found == NULL) {
        return;
    }

    if (found->expected != 0) {
        expected = proto_tree_add_uint64(message->tree, hf_iexequities_orderentry_expected_sequence, message->tvb, 0, 0, found->expected);
        proto_item_set_generated(expected);
    }

    switch (found->state) {
    case SEQUENCE_GAP:
        expert_add_info_format(message->pinfo, number, &ei_iexequities_orderentry_sequence_gap,
            "Sequence number %" PRIu64 " is higher than expected %" PRIu64 ", %" PRIu64 " missing",
            message->sequence, found->expected, message->sequence - found->expected);
        break;
    case SEQUENCE_LOW:
        expert_add_info_format(message->pinfo, number, &ei_iexequities_orderentry_sequence_low,
            "Sequence number %" PRIu64 " is lower than expected %" PRIu64, message->sequence, found->expected);
        break;
    case SEQUENCE_DUPLICATE:
        expert_add_info(message->pinfo, number, &ei_iexequities_orderentry_sequence_duplicate);
        break;
    case SEQUENCE_RESET:
        expert_add_info_format(message->pinfo, number, &ei_iexequities_orderentry_sequence_reset,
            "Sequence number is reset to %" PRIu64, message->new_sequence);
        break;
    case SEQUENCE_LOWERED:
        expert_add_info_format(message->pinfo, number, &ei_iexequities_orderentry_sequence_lowered,
            "New sequence number %" PRIu64 " is lower than it may be", message->new_sequence);
        break;
    case SEQUENCE_EXPECTED:
        break;
    }
}

/* A message as it lies in the stream */
typedef struct {
    int  size;     /* bytes of it there are */
    int  trailer;  /* offset of its checksum field, its size where it has none */
    int  body;     /* offset its BodyLength counts from, zero where that is not known */
    bool complete; /* is all of it there */
    bool framed;   /* does its BodyLength lead to its checksum */
    uint32_t missing; /* bytes more it needs, where it is not complete */
} fix_frame;

/* Most digits of a BodyLength */
#define BODY_LENGTH_DIGITS 7

/* Does a message start here, as far as there are bytes to tell */
static inline bool
starts_frame(const uint8_t *data, int available)
{
    return memcmp(data, FRAME_START, MIN(available, FRAME_START_SIZE)) == 0;
}

/* Offset of the next whole message start */
static int
find_frame(const uint8_t *data, int offset, int length)
{
    while (length - offset >= FRAME_START_SIZE) {
        const uint8_t *start = (const uint8_t *)memchr(data + offset, FRAME_START[0], length - offset);

        if (start == NULL) {
            return length;
        }

        offset = (int)(start - data);

        if (length - offset >= FRAME_START_SIZE && starts_frame(start, length - offset)) {
            return offset;
        }

        offset++;
    }

    return length;
}

/* Is the checksum field here */
static inline bool
is_trailer(const uint8_t *data)
{
    return memcmp(data, CHECKSUM_START, CHECKSUM_START_SIZE) == 0 && data[TRAILER_SIZE - 1] == SOH;
}

/* A message its BodyLength does not frame, taken up to the next one */
static void
cut_frame(const uint8_t *data, int available, fix_frame *frame)
{
    frame->size = find_frame(data, FRAME_START_SIZE, available);
    frame->trailer = frame->size;
    frame->complete = true;

    if (frame->size > TRAILER_SIZE && is_trailer(data + frame->size - TRAILER_SIZE)) {
        frame->trailer = frame->size - TRAILER_SIZE;
    }
}

/* Find the end of the message at the start of the data */
static void
measure_frame(const uint8_t *data, int available, fix_frame *frame)
{
    const uint8_t *soh = (const uint8_t *)memchr(data, SOH, MIN(available, 16));
    uint32_t length = 0;
    int digits = 0;
    int at;

    frame->size = available;
    frame->trailer = available;
    frame->body = 0;
    frame->complete = false;
    frame->framed = false;
    frame->missing = DESEGMENT_ONE_MORE_SEGMENT;

    if (soh == NULL) {
        if (available >= 16) {
            cut_frame(data, available, frame);
        }
        return;
    }

    at = (int)(soh - data) + 1;

    if (available - at < BODY_LENGTH_START_SIZE) {
        return;
    }

    if (memcmp(data + at, BODY_LENGTH_START, BODY_LENGTH_START_SIZE) != 0) {
        cut_frame(data, available, frame);
        return;
    }

    at += BODY_LENGTH_START_SIZE;

    while (at < available && digits < BODY_LENGTH_DIGITS && g_ascii_isdigit(data[at])) {
        length = length * 10 + (data[at] - '0');
        digits++;
        at++;
    }

    if (at == available) {
        return;
    }

    if (digits == 0 || data[at] != SOH) {
        cut_frame(data, available, frame);
        return;
    }

    frame->body = at + 1;

    if (length > (uint32_t)(available - frame->body) || length + TRAILER_SIZE > (uint32_t)(available - frame->body)) {
        frame->missing = length + TRAILER_SIZE - (uint32_t)(available - frame->body);
        return;
    }

    frame->trailer = frame->body + (int)length;

    if (data[frame->trailer - 1] != SOH || !is_trailer(data + frame->trailer)) {
        cut_frame(data, available, frame);
        return;
    }

    frame->size = frame->trailer + TRAILER_SIZE;
    frame->complete = true;
    frame->framed = true;
}

/* Check the CheckSum, the sum of every byte before it */
static void
dissect_checksum(fix_message *message, int start, const fix_field *field)
{
    uint32_t sum = 0;
    uint32_t verdict = PROTO_CHECKSUM_E_GOOD;
    proto_item *status;

    for (int index = start; index < field->start; index++) {
        sum += message->data[index];
    }

    sum %= 256;

    if (!add_unsigned(message, hf_iexequities_orderentry_checksum, field)) {
        return;
    }

    if (field->length != 3 || message->number != sum) {
        expert_add_info_format(message->pinfo, message->field, &ei_iexequities_orderentry_checksum, "Bad checksum, it should be %03u", sum);
        verdict = PROTO_CHECKSUM_E_BAD;
    }

    status = proto_tree_add_uint(message->tree, hf_iexequities_orderentry_checksum_status, message->tvb, field->value, field->length, verdict);
    proto_item_set_generated(status);
}

/* Read one message, BeginString to CheckSum */
static void
dissect_frame(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, const uint8_t *data, int start, const fix_frame *frame, fix_session *session, uint32_t key)
{
    fix_message message = { 0 };
    fix_field field;
    uint64_t type = 0;
    int offset = start;

    message.tvb = tvb;
    message.pinfo = pinfo;
    message.data = data;
    message.end = start + frame->trailer;
    message.whole = frame->complete;
    message.item = proto_tree_add_item(tree, proto_iexequities_orderentry, tvb, start, frame->size, ENC_NA);
    message.tree = proto_item_add_subtree(message.item, ett_iexequities_orderentry);

    if (read_field(&message, offset, &field)) {
        add_text(&message, hf_iexequities_orderentry_beginstring, &field);
        offset = field.next;
    }

    if (read_field(&message, offset, &field) && field.tag == TAG_BODYLENGTH) {
        add_unsigned(&message, hf_iexequities_orderentry_bodylength, &field);
        offset = field.next;

        if (frame->complete && !frame->framed) {
            expert_add_info_format(pinfo, message.field, &ei_iexequities_orderentry_body_length, "BodyLength is %" PRIu64 ", the body is %d bytes",
                message.number, message.end - offset);
        }
    } else if (frame->complete) {
        expert_add_info_format(pinfo, message.item, &ei_iexequities_orderentry_field_order, "BodyLength is not the second field");
    }

    if (read_field(&message, offset, &field) && field.tag == TAG_MSGTYPE) {
        type = pack_value(&message, &field);
    } else if (frame->complete) {
        expert_add_info_format(pinfo, message.item, &ei_iexequities_orderentry_field_order, "MsgType is not the third field");
    }

    dissect_message(&message, resolve_sender(&message, session, type), type, offset);

    check_sequence(&message, session, key);

    /* The checksum lies past where the message's fields end */
    offset = message.end;
    message.end = start + frame->size;

    if (read_field(&message, offset, &field)) {
        dissect_checksum(&message, start, &field);
    } else if (frame->complete) {
        add_missing(&message, message.item, hf_iexequities_orderentry_checksum);
    }
}

static int
dissect_iexequities_orderentry(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    const struct tcpinfo *tcp = (const struct tcpinfo *)data;
    const int length = (int)tvb_captured_length(tvb);
    const uint8_t *bytes;
    fix_session *session;
    int offset = 0;
    uint32_t stream = 0;

    if (tcp != NULL) {
        stream = tcp->seq;
    }

    if (length == 0) {
        return 0;
    }

    bytes = tvb_get_ptr(tvb, 0, length);
    session = session_for(pinfo);

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "IEXEQUITIES.ORDERENTRY.FIX");
    col_clear(pinfo->cinfo, COL_INFO);

    while (offset < length) {
        fix_frame frame;

        /* Bytes from a message whose start was not seen */
        if (!starts_frame(bytes + offset, length - offset)) {
            const int next = find_frame(bytes, offset, length);

            proto_tree_add_item(tree, hf_iexequities_orderentry_continuation, tvb, offset, next - offset, ENC_NA);
            col_append_sep_str(pinfo->cinfo, COL_INFO, NULL, "Continuation");
            offset = next;
            continue;
        }

        measure_frame(bytes + offset, length - offset, &frame);

        if (!frame.complete && iexequities_orderentry_desegment && pinfo->can_desegment) {
            pinfo->desegment_offset = offset;
            pinfo->desegment_len = frame.missing;
            return length;
        }

        dissect_frame(tvb, pinfo, tree, bytes, offset, &frame, session, stream + (uint32_t)offset);
        offset += frame.size;
    }

    return length;
}

static bool
dissect_iexequities_orderentry_heur(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    if (tvb_captured_length(tvb) < (unsigned)FRAME_START_SIZE || tvb_memeql(tvb, 0, (const uint8_t *)FRAME_START, FRAME_START_SIZE) != 0) {
        return false;
    }

    conversation_set_dissector(find_or_create_conversation(pinfo), iexequities_orderentry_handle);
    dissect_iexequities_orderentry(tvb, pinfo, tree, data);

    return true;
}

void
proto_register_iexequities_orderentry(void)
{
    static hf_register_info hf[] = {
        { &hf_iexequities_orderentry_account,
          { "Account (1)", "iexequities.orderentry.account",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_avgprice,
          { "AvgPrice (6)", "iexequities.orderentry.avgprice",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_beginseqno,
          { "BeginSeqNo (7)", "iexequities.orderentry.beginseqno",
            FT_UINT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_beginstring,
          { "BeginString (8)", "iexequities.orderentry.beginstring",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_bodylength,
          { "BodyLength (9)", "iexequities.orderentry.bodylength",
            FT_UINT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_checksum,
          { "CheckSum (10)", "iexequities.orderentry.checksum",
            FT_UINT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_clordid,
          { "ClOrdID (11)", "iexequities.orderentry.clordid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_cumqty,
          { "CumQty (14)", "iexequities.orderentry.cumqty",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_endseqno,
          { "EndSeqNo (16)", "iexequities.orderentry.endseqno",
            FT_UINT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_execid,
          { "ExecID (17)", "iexequities.orderentry.execid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_execinst,
          { "ExecInst (18)", "iexequities.orderentry.execinst",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_execrefid,
          { "ExecRefID (19)", "iexequities.orderentry.execrefid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_exectranstype,
          { "ExecTransType (20)", "iexequities.orderentry.exectranstype",
            FT_CHAR, BASE_HEX, VALS(iexequities_orderentry_exectranstype_vals), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_handlinst,
          { "HandlInst (21)", "iexequities.orderentry.handlinst",
            FT_CHAR, BASE_HEX, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_lastmkt,
          { "LastMkt (30)", "iexequities.orderentry.lastmkt",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_lastpx,
          { "LastPx (31)", "iexequities.orderentry.lastpx",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_lastshares,
          { "LastShares (32)", "iexequities.orderentry.lastshares",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_msgseqnum,
          { "MsgSeqNum (34)", "iexequities.orderentry.msgseqnum",
            FT_UINT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_msgtype,
          { "MsgType (35)", "iexequities.orderentry.msgtype",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_newseqno,
          { "NewSeqNo (36)", "iexequities.orderentry.newseqno",
            FT_UINT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_orderid,
          { "OrderID (37)", "iexequities.orderentry.orderid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_orderqty,
          { "OrderQty (38)", "iexequities.orderentry.orderqty",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_ordstatus,
          { "OrdStatus (39)", "iexequities.orderentry.ordstatus",
            FT_CHAR, BASE_HEX, VALS(iexequities_orderentry_ordstatus_vals), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_ordtype,
          { "OrdType (40)", "iexequities.orderentry.ordtype",
            FT_CHAR, BASE_HEX, VALS(iexequities_orderentry_ordtype_vals), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_origclordid,
          { "OrigClOrdID (41)", "iexequities.orderentry.origclordid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_origtime,
          { "OrigTime (42)", "iexequities.orderentry.origtime",
            FT_ABSOLUTE_TIME, ABSOLUTE_TIME_UTC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_possdupflag,
          { "PossDupFlag (43)", "iexequities.orderentry.possdupflag",
            FT_BOOLEAN, BASE_NONE, TFS(&iexequities_orderentry_flag_tfs), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_price,
          { "Price (44)", "iexequities.orderentry.price",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_refseqnum,
          { "RefSeqNum (45)", "iexequities.orderentry.refseqnum",
            FT_UINT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_ordercapacity,
          { "OrderCapacity (47)", "iexequities.orderentry.ordercapacity",
            FT_CHAR, BASE_HEX, VALS(iexequities_orderentry_ordercapacity_vals), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_sendercompid,
          { "SenderCompID (49)", "iexequities.orderentry.sendercompid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_sendingtime,
          { "SendingTime (52)", "iexequities.orderentry.sendingtime",
            FT_ABSOLUTE_TIME, ABSOLUTE_TIME_UTC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_side,
          { "Side (54)", "iexequities.orderentry.side",
            FT_CHAR, BASE_HEX, VALS(iexequities_orderentry_side_vals), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_symbol,
          { "Symbol (55)", "iexequities.orderentry.symbol",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_targetcompid,
          { "TargetCompID (56)", "iexequities.orderentry.targetcompid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_text,
          { "Text (58)", "iexequities.orderentry.text",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_timeinforce,
          { "TimeInForce (59)", "iexequities.orderentry.timeinforce",
            FT_CHAR, BASE_HEX, VALS(iexequities_orderentry_timeinforce_vals), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_transacttime,
          { "TransactTime (60)", "iexequities.orderentry.transacttime",
            FT_ABSOLUTE_TIME, ABSOLUTE_TIME_UTC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_symbolsfx,
          { "SymbolSfx (65)", "iexequities.orderentry.symbolsfx",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_possresend,
          { "PossResend (97)", "iexequities.orderentry.possresend",
            FT_BOOLEAN, BASE_NONE, TFS(&iexequities_orderentry_flag_tfs), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_cxlrejreason,
          { "CxlRejReason (102)", "iexequities.orderentry.cxlrejreason",
            FT_INT64, BASE_DEC|BASE_VAL64_STRING, VALS64(iexequities_orderentry_cxlrejreason_vals), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_ordrejreason,
          { "OrdRejReason (103)", "iexequities.orderentry.ordrejreason",
            FT_INT64, BASE_DEC|BASE_VAL64_STRING, VALS64(iexequities_orderentry_ordrejreason_vals), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_heartbtint,
          { "HeartBtInt (108)", "iexequities.orderentry.heartbtint",
            FT_INT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_clientid,
          { "ClientID (109)", "iexequities.orderentry.clientid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_minqty,
          { "MinQty (110)", "iexequities.orderentry.minqty",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_maxfloor,
          { "MaxFloor (111)", "iexequities.orderentry.maxfloor",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_testreqid,
          { "TestReqID (112)", "iexequities.orderentry.testreqid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_locatereqd,
          { "LocateReqd (114)", "iexequities.orderentry.locatereqd",
            FT_BOOLEAN, BASE_NONE, TFS(&iexequities_orderentry_locatereqd_tfs), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_onbehalfofcompid,
          { "OnBehalfOfCompID (115)", "iexequities.orderentry.onbehalfofcompid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_origsendingtime,
          { "OrigSendingTime (122)", "iexequities.orderentry.origsendingtime",
            FT_ABSOLUTE_TIME, ABSOLUTE_TIME_UTC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_gapfillflag,
          { "GapFillFlag (123)", "iexequities.orderentry.gapfillflag",
            FT_BOOLEAN, BASE_NONE, TFS(&iexequities_orderentry_gapfillflag_tfs), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_expiretime,
          { "ExpireTime (126)", "iexequities.orderentry.expiretime",
            FT_ABSOLUTE_TIME, ABSOLUTE_TIME_UTC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_delivertocompid,
          { "DeliverToCompID (128)", "iexequities.orderentry.delivertocompid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_exectype,
          { "ExecType (150)", "iexequities.orderentry.exectype",
            FT_CHAR, BASE_HEX, VALS(iexequities_orderentry_exectype_vals), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_leavesqty,
          { "LeavesQty (151)", "iexequities.orderentry.leavesqty",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_secondaryorderid,
          { "SecondaryOrderID (198)", "iexequities.orderentry.secondaryorderid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_pegdifference,
          { "PegDifference (211)", "iexequities.orderentry.pegdifference",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_refmsgtype,
          { "RefMsgType (372)", "iexequities.orderentry.refmsgtype",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_sessionrejectreason,
          { "SessionRejectReason (373)", "iexequities.orderentry.sessionrejectreason",
            FT_INT64, BASE_DEC|BASE_VAL64_STRING, VALS64(iexequities_orderentry_sessionrejectreason_vals), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_contrabroker,
          { "ContraBroker (375)", "iexequities.orderentry.contrabroker",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_execrestatementreason,
          { "ExecRestatementReason (378)", "iexequities.orderentry.execrestatementreason",
            FT_INT64, BASE_DEC|BASE_VAL64_STRING, VALS64(iexequities_orderentry_execrestatementreason_vals), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_businessrejectreason,
          { "BusinessRejectReason (380)", "iexequities.orderentry.businessrejectreason",
            FT_INT64, BASE_DEC|BASE_VAL64_STRING, VALS64(iexequities_orderentry_businessrejectreason_vals), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_nocontrabrokers,
          { "NoContraBrokers (382)", "iexequities.orderentry.nocontrabrokers",
            FT_UINT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_cxlrejresponseto,
          { "CxlRejResponseTo (434)", "iexequities.orderentry.cxlrejresponseto",
            FT_CHAR, BASE_HEX, VALS(iexequities_orderentry_cxlrejresponseto_vals), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_lastliquidityind,
          { "LastLiquidityInd (851)", "iexequities.orderentry.lastliquidityind",
            FT_INT64, BASE_DEC|BASE_VAL64_STRING, VALS64(iexequities_orderentry_lastliquidityind_vals), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_trdmatchid,
          { "TrdMatchID (880)", "iexequities.orderentry.trdmatchid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_antiinternalizationqualifiersaiqid,
          { "AntiInternalizationQualifiersAIQID (7928)", "iexequities.orderentry.antiinternalizationqualifiersaiqid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_displayrange,
          { "DisplayRange (8020)", "iexequities.orderentry.displayrange",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_investorid,
          { "InvestorID (8484)", "iexequities.orderentry.investorid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_displayinst,
          { "DisplayInst (9140)", "iexequities.orderentry.displayinst",
            FT_CHAR, BASE_HEX, VALS(iexequities_orderentry_displayinst_vals), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_routinginst,
          { "RoutingInst (9303)", "iexequities.orderentry.routinginst",
            FT_CHAR, BASE_HEX, VALS(iexequities_orderentry_routinginst_vals), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_extendedexecinst,
          { "ExtendedExecInst (9416)", "iexequities.orderentry.extendedexecinst",
            FT_CHAR, BASE_HEX, VALS(iexequities_orderentry_extendedexecinst_vals), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_minqtyinstruction,
          { "MinQtyInstruction (9500)", "iexequities.orderentry.minqtyinstruction",
            FT_CHAR, BASE_HEX, VALS(iexequities_orderentry_minqtyinstruction_vals), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_effectivelimitprice,
          { "EffectiveLimitPrice (9690)", "iexequities.orderentry.effectivelimitprice",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_displayprice,
          { "DisplayPrice (9692)", "iexequities.orderentry.displayprice",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_tradeliquidityindicator,
          { "TradeLiquidityIndicator (9730)", "iexequities.orderentry.tradeliquidityindicator",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_feecode,
          { "FeeCode (9882)", "iexequities.orderentry.feecode",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_cancelinsteadofslide,
          { "CancelInsteadOfSlide (20003)", "iexequities.orderentry.cancelinsteadofslide",
            FT_INT64, BASE_DEC|BASE_VAL64_STRING, VALS64(iexequities_orderentry_cancelinsteadofslide_vals), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_cxlpxback,
          { "CxlPxBack (20050)", "iexequities.orderentry.cxlpxback",
            FT_CHAR, BASE_HEX, VALS(iexequities_orderentry_cxlpxback_vals), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_restateonentry,
          { "RestateOnEntry (20051)", "iexequities.orderentry.restateonentry",
            FT_INT64, BASE_DEC|BASE_VAL64_STRING, VALS64(iexequities_orderentry_restateonentry_vals), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_sigversion,
          { "SigVersion (20067)", "iexequities.orderentry.sigversion",
            FT_INT64, BASE_DEC|BASE_VAL64_STRING, VALS64(iexequities_orderentry_sigversion_vals), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_stpreason,
          { "STPReason (21004)", "iexequities.orderentry.stpreason",
            FT_CHAR, BASE_HEX, VALS(iexequities_orderentry_stpreason_vals), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_meorderid,
          { "MEOrderID (29421)", "iexequities.orderentry.meorderid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_checksum_status,
          { "Checksum Status", "iexequities.orderentry.checksum.status",
            FT_UINT8, BASE_NONE, VALS(proto_checksum_vals), 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_expected_sequence,
          { "Expected Sequence Number", "iexequities.orderentry.sequence.expected",
            FT_UINT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_iexequities_orderentry_invalid_value,
          { "Invalid Value", "iexequities.orderentry.invalid",
            FT_STRING, BASE_NONE, NULL, 0x0, "Value that is not of its field's type", HFILL }
        },
        { &hf_iexequities_orderentry_undefined_field,
          { "Undefined Field", "iexequities.orderentry.undefined",
            FT_STRING, BASE_NONE, NULL, 0x0, "Field its message does not have", HFILL }
        },
        { &hf_iexequities_orderentry_malformed_field,
          { "Malformed Field", "iexequities.orderentry.malformed",
            FT_BYTES, BASE_SHOW_ASCII_PRINTABLE, NULL, 0x0, "Bytes that are not tag=value", HFILL }
        },
        { &hf_iexequities_orderentry_continuation,
          { "Continuation Data", "iexequities.orderentry.continuation",
            FT_BYTES, BASE_SHOW_ASCII_PRINTABLE, NULL, 0x0, "Bytes of a message whose start was not seen", HFILL }
        },
    };

    static int *ett[] = {
        &ett_iexequities_orderentry,
        &ett_iexequities_orderentry_group,
        &ett_iexequities_orderentry_entry,
    };

    static ei_register_info ei[] = {
        { &ei_iexequities_orderentry_field_malformed,
          { "iexequities.orderentry.field.malformed", PI_MALFORMED, PI_ERROR,
            "Field is not tag=value", EXPFILL }
        },
        { &ei_iexequities_orderentry_field_required,
          { "iexequities.orderentry.field.required", PI_PROTOCOL, PI_WARN,
            "Required field is missing", EXPFILL }
        },
        { &ei_iexequities_orderentry_field_repeated,
          { "iexequities.orderentry.field.repeated", PI_PROTOCOL, PI_WARN,
            "Field appears more than once", EXPFILL }
        },
        { &ei_iexequities_orderentry_field_undefined,
          { "iexequities.orderentry.field.undefined", PI_PROTOCOL, PI_WARN,
            "Field is not defined for this message", EXPFILL }
        },
        { &ei_iexequities_orderentry_field_order,
          { "iexequities.orderentry.field.order", PI_PROTOCOL, PI_WARN,
            "Field is out of order", EXPFILL }
        },
        { &ei_iexequities_orderentry_value_empty,
          { "iexequities.orderentry.value.empty", PI_PROTOCOL, PI_WARN,
            "Field has no value", EXPFILL }
        },
        { &ei_iexequities_orderentry_value_invalid,
          { "iexequities.orderentry.value.invalid", PI_PROTOCOL, PI_WARN,
            "Value is not of the field's type", EXPFILL }
        },
        { &ei_iexequities_orderentry_value_unlisted,
          { "iexequities.orderentry.value.unlisted", PI_PROTOCOL, PI_NOTE,
            "Value is not listed in the specification", EXPFILL }
        },
        { &ei_iexequities_orderentry_value_long,
          { "iexequities.orderentry.value.long", PI_PROTOCOL, PI_WARN,
            "Value is longer than the specification allows", EXPFILL }
        },
        { &ei_iexequities_orderentry_group_count,
          { "iexequities.orderentry.group.count", PI_PROTOCOL, PI_WARN,
            "Group count does not match its entries", EXPFILL }
        },
        { &ei_iexequities_orderentry_data_length,
          { "iexequities.orderentry.data.length", PI_PROTOCOL, PI_WARN,
            "Data is not the length its length field states", EXPFILL }
        },
        { &ei_iexequities_orderentry_body_length,
          { "iexequities.orderentry.bodylength.bad", PI_PROTOCOL, PI_ERROR,
            "BodyLength does not match the body", EXPFILL }
        },
        { &ei_iexequities_orderentry_checksum,
          { "iexequities.orderentry.checksum.bad", PI_CHECKSUM, PI_ERROR,
            "Bad checksum", EXPFILL }
        },
        { &ei_iexequities_orderentry_message_unknown,
          { "iexequities.orderentry.message.unknown", PI_UNDECODED, PI_WARN,
            "MsgType is not in the specification", EXPFILL }
        },
        { &ei_iexequities_orderentry_message_side,
          { "iexequities.orderentry.message.side", PI_PROTOCOL, PI_WARN,
            "Message is not one this side sends", EXPFILL }
        },
        { &ei_iexequities_orderentry_sequence_gap,
          { "iexequities.orderentry.sequence.gap", PI_SEQUENCE, PI_WARN,
            "Sequence number is higher than expected", EXPFILL }
        },
        { &ei_iexequities_orderentry_sequence_low,
          { "iexequities.orderentry.sequence.low", PI_SEQUENCE, PI_ERROR,
            "Sequence number is lower than expected", EXPFILL }
        },
        { &ei_iexequities_orderentry_sequence_duplicate,
          { "iexequities.orderentry.sequence.duplicate", PI_SEQUENCE, PI_NOTE,
            "Possible duplicate of an earlier message", EXPFILL }
        },
        { &ei_iexequities_orderentry_sequence_reset,
          { "iexequities.orderentry.sequence.reset", PI_SEQUENCE, PI_NOTE,
            "Sequence number is reset", EXPFILL }
        },
        { &ei_iexequities_orderentry_sequence_lowered,
          { "iexequities.orderentry.sequence.lowered", PI_SEQUENCE, PI_ERROR,
            "New sequence number is lower than expected", EXPFILL }
        },
    };

    expert_module_t *experts;
    module_t *preferences;

    proto_iexequities_orderentry = proto_register_protocol("IEX Order Entry Fix", "IEXEQUITIES.ORDERENTRY.FIX", "iexequities.orderentry");

    proto_register_field_array(proto_iexequities_orderentry, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    experts = expert_register_protocol(proto_iexequities_orderentry);
    expert_register_field_array(experts, ei, array_length(ei));

    preferences = prefs_register_protocol(proto_iexequities_orderentry, NULL);
    prefs_register_bool_preference(preferences, "desegment",
        "Reassemble messages spanning multiple TCP segments",
        "Whether messages spanning multiple TCP segments are reassembled."
        " To use this option, you must also enable \"Allow subdissectors to reassemble TCP streams\" in the TCP protocol settings.",
        &iexequities_orderentry_desegment);
    prefs_register_enum_preference(preferences, "role.assume",
        "Assume role",
        "Connection role assumed for every frame, for captures that start mid conversation",
        &iexequities_orderentry_assume_role, iexequities_orderentry_assume_role_vals, false);
    prefs_register_uint_preference(preferences, "role.acceptorport",
        "Acceptor port",
        "Port the acceptor listens on, 0 resolves each frame's role from its conversation",
        10, &iexequities_orderentry_acceptor_port);
    prefs_register_bool_preference(preferences, "role.swapsides",
        "Swap sides",
        "The first frame seen of each conversation was the acceptor's, not the initiator's, for captures that start mid conversation."
        " A connect, or a message only one side sends, tells the sides without it.",
        &iexequities_orderentry_swap_sides);

    iexequities_orderentry_handle = register_dissector("iexequities_orderentry", dissect_iexequities_orderentry, proto_iexequities_orderentry);
}

void
proto_reg_handoff_iexequities_orderentry(void)
{
    dissector_add_for_decode_as_with_preference("tcp.port", iexequities_orderentry_handle);

    /* Every Fix venue starts its messages alike, so this is turned on only by choice */
    heur_dissector_add("tcp", dissect_iexequities_orderentry_heur, "IEX Order Entry Fix over TCP",
        "iexequities_orderentry_tcp", proto_iexequities_orderentry, HEURISTIC_DISABLE);
}
