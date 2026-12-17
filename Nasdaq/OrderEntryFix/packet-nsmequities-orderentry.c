/* packet-nsmequities-orderentry.c
 * Nasdaq Order Entry Fix Wireshark Dissector
 *
 * Protocol:
 *   Organization: National Association of Securities Dealers Automated Quotations (Nasdaq)
 *   Version: 4.2
 *   Publication: Wednesday, June 3, 2026
 *   Specification: inet_fix_sb.pdf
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

void proto_register_nsmequities_orderentry(void);
void proto_reg_handoff_nsmequities_orderentry(void);

static dissector_handle_t nsmequities_orderentry_handle;

static int proto_nsmequities_orderentry;

/* Tags */
#define TAG_ACCOUNT                   1
#define TAG_AVGPX                     6
#define TAG_BEGINSEQNO                7
#define TAG_BEGINSTRING               8
#define TAG_BODYLENGTH                9
#define TAG_CHECKSUM                  10
#define TAG_CLORDID                   11
#define TAG_CUMQTY                    14
#define TAG_ENDSEQNO                  16
#define TAG_EXECID                    17
#define TAG_EXECINST                  18
#define TAG_EXECREFID                 19
#define TAG_EXECTRANSTYPE             20
#define TAG_HANDLINST                 21
#define TAG_LASTPX                    31
#define TAG_LASTSHARES                32
#define TAG_MSGSEQNUM                 34
#define TAG_MSGTYPE                   35
#define TAG_NEWSEQNO                  36
#define TAG_ORDERID                   37
#define TAG_ORDERQTY                  38
#define TAG_ORDSTATUS                 39
#define TAG_ORDTYPE                   40
#define TAG_ORIGCLORDID               41
#define TAG_POSSDUPFLAG               43
#define TAG_PRICE                     44
#define TAG_REFSEQNUM                 45
#define TAG_RULE80A                   47
#define TAG_SENDERCOMPID              49
#define TAG_SENDERSUBID               50
#define TAG_SENDINGTIME               52
#define TAG_SIDE                      54
#define TAG_SYMBOL                    55
#define TAG_TARGETCOMPID              56
#define TAG_TARGETSUBID               57
#define TAG_TEXT                      58
#define TAG_TIMEINFORCE               59
#define TAG_TRANSACTTIME              60
#define TAG_SETTLMNTTYP               63
#define TAG_FUTSETTDATE               64
#define TAG_TRADEDATE                 75
#define TAG_EXECBROKER                76
#define TAG_RAWDATALENGTH             95
#define TAG_RAWDATA                   96
#define TAG_POSSRESEND                97
#define TAG_ENCRYPTMETHOD             98
#define TAG_CXLREJREASON              102
#define TAG_ORDREJREASON              103
#define TAG_HEARTBTINT                108
#define TAG_CLIENTID                  109
#define TAG_MINQTY                    110
#define TAG_MAXFLOOR                  111
#define TAG_TESTREQID                 112
#define TAG_LOCATEREQD                114
#define TAG_ORIGSENDINGTIME           122
#define TAG_GAPFILLFLAG               123
#define TAG_EXPIRETIME                126
#define TAG_RESETSEQNUMFLAG           141
#define TAG_EXECTYPE                  150
#define TAG_LEAVESQTY                 151
#define TAG_PEGDIFFERENCE             211
#define TAG_REFTAGID                  371
#define TAG_REFMSGTYPE                372
#define TAG_SESSIONREJECTREASON       373
#define TAG_CONTRABROKER              375
#define TAG_EXECRESTATEMENTREASON     378
#define TAG_NOCONTRABROKERS           382
#define TAG_CXLREJRESPONSETO          434
#define TAG_REJECTREASON              532
#define TAG_LASTLIQUIDITYIND          851
#define TAG_AIQSTRATEGY               7928
#define TAG_DISPLAYRANGE              8020
#define TAG_DISPLAYINST               9140
#define TAG_CROSSTRADEFLAG            9355
#define TAG_DISPLAYEXECINST           9391
#define TAG_DISPLAYPRICE              9392
#define TAG_MARKETABILITYINSTRUCTIONS 9395
#define TAG_DISPLAYPEGDIFFERENCE      9396
#define TAG_LIQUIDITYFLAG             9882
#define TAG_CUSTOMERTYPE              20006
#define TAG_INTRADAYINDICATIVEPRICE   20007
#define TAG_GROUPID                   20107
#define TAG_LOCATEBROKER              21002
#define TAG_PURGEREQUESTTYPE          22202
#define TAG_PURGEREQUESTRESPONSE      22203
#define TAG_EXTENDEDREASONCODE        22204
#define TAG_AIQGROUPID                22205

/* Message types */
#define MSGTYPE_HEARTBEAT                 '0'
#define MSGTYPE_LOGON                     'A'
#define MSGTYPE_LOGOUT                    '5'
#define MSGTYPE_NEWORDERSINGLE            'D'
#define MSGTYPE_ORDERCANCELREPLACEREQUEST 'G'
#define MSGTYPE_ORDERCANCELREQUEST        'F'
#define MSGTYPE_ORDERPURGEREQUEST         UINT64_C(0x5051) /* PQ */
#define MSGTYPE_REJECT                    '3'
#define MSGTYPE_RESENDREQUEST             '2'
#define MSGTYPE_SEQUENCERESET             '4'
#define MSGTYPE_TESTREQUEST               '1'
#define MSGTYPE_EXECUTIONREPORT           '8'
#define MSGTYPE_ORDERCANCELREJECT         '9'
#define MSGTYPE_ORDERPURGERESPONSE        UINT64_C(0x5052) /* PR */

/* ExecInst (18) */
#define VALUE_EXECINST_TRADE_NOW                      'B'
#define VALUE_EXECINST_INAV_PEGGING                   'I'
#define VALUE_EXECINST_MIDPOINT_PEG                   'M'
#define VALUE_EXECINST_NO_PEG                         'N'
#define VALUE_EXECINST_MARKET_PEG                     'P'
#define VALUE_EXECINST_QUOTING_PEG_MARKET_MAKERS_ONLY 'Q'
#define VALUE_EXECINST_PRIMARY_PEG                    'R'
#define VALUE_EXECINST_TRADE_NOW_OPT_OUT              'b'
#define VALUE_EXECINST_INTERMARKET_SWEEP_ORDER_ISO    'f'

/* ExecTransType (20) */
#define VALUE_EXECTRANSTYPE_NEW     '0'
#define VALUE_EXECTRANSTYPE_CANCEL  '1'
#define VALUE_EXECTRANSTYPE_CORRECT '2'

/* HandlInst (21) */
#define VALUE_HANDLINST_1 '1'

/* OrdStatus (39) */
#define VALUE_ORDSTATUS_NEW            '0'
#define VALUE_ORDSTATUS_PARTIAL_FILL   '1'
#define VALUE_ORDSTATUS_FILLED         '2'
#define VALUE_ORDSTATUS_CANCELED       '4'
#define VALUE_ORDSTATUS_REPLACED       '5'
#define VALUE_ORDSTATUS_PENDING_CANCEL '6'
#define VALUE_ORDSTATUS_REJECTED       '8'
#define VALUE_ORDSTATUS_PENDING_NEW    'A'

/* OrdType (40) */
#define VALUE_ORDTYPE_MARKET '1'
#define VALUE_ORDTYPE_LIMIT  '2'
#define VALUE_ORDTYPE_PEGGED 'P'

/* Side (54) */
#define VALUE_SIDE_BUY               '1'
#define VALUE_SIDE_SELL              '2'
#define VALUE_SIDE_SELL_SHORT        '5'
#define VALUE_SIDE_SELL_SHORT_EXEMPT '6'

/* TimeInForce (59) */
#define VALUE_TIMEINFORCE_MARKET_HOURS_DAY       '0'
#define VALUE_TIMEINFORCE_1                      '1'
#define VALUE_TIMEINFORCE_ON_OPEN                '2'
#define VALUE_TIMEINFORCE_IMMEDIATE_OR_CANCEL    '3'
#define VALUE_TIMEINFORCE_5                      '5'
#define VALUE_TIMEINFORCE_GOOD_TILL_TIME         '6'
#define VALUE_TIMEINFORCE_ON_CLOSE               '7'
#define VALUE_TIMEINFORCE_A                      'A'
#define VALUE_TIMEINFORCE_EXTENDED_TRADING_CLOSE 'E'

/* CxlRejReason (102) */
#define VALUE_CXLREJREASON_TOO_LATE_TO_CANCEL 0
#define VALUE_CXLREJREASON_UNKNOWN_ORDER      1

/* OrdRejReason (103) */
#define VALUE_ORDREJREASON_BROKER_OPTION       0
#define VALUE_ORDREJREASON_UNKNOWN_SYMBOL      1
#define VALUE_ORDREJREASON_EXCHANGE_CLOSED     2
#define VALUE_ORDREJREASON_ORDER_EXCEEDS_LIMIT 3
#define VALUE_ORDREJREASON_TOO_LATE_TO_ENTER   4
#define VALUE_ORDREJREASON_UNKNOWN_ORDER       5
#define VALUE_ORDREJREASON_DUPLICATE_ORDER_E_G 6
#define VALUE_ORDREJREASON_7                   7
#define VALUE_ORDREJREASON_STALE_ORDER         8

/* ExecType (150) */
#define VALUE_EXECTYPE_NEW            '0'
#define VALUE_EXECTYPE_PARTIAL_FILL   '1'
#define VALUE_EXECTYPE_FILLED         '2'
#define VALUE_EXECTYPE_CANCELED       '4'
#define VALUE_EXECTYPE_REPLACED       '5'
#define VALUE_EXECTYPE_PENDING_CANCEL '6'
#define VALUE_EXECTYPE_REJECTED       '8'
#define VALUE_EXECTYPE_PENDING_NEW    'A'
#define VALUE_EXECTYPE_RESTATED       'D'

/* ContraBroker (375) */
#define VALUE_CONTRABROKER_ROUTED_TO_24_EXCHANGE                 UINT64_C(0x32344551) /* 24EQ */
#define VALUE_CONTRABROKER_ROUTED_TO_NYSE_ARCA                   UINT64_C(0x41524358) /* ARCX */
#define VALUE_CONTRABROKER_ROUTED_TO_BATS                        UINT64_C(0x42415453) /* BATS */
#define VALUE_CONTRABROKER_ROUTED_TO_BATS_Y                      UINT64_C(0x42415459) /* BATY */
#define VALUE_CONTRABROKER_ROUTED_TO_EDGA                        UINT64_C(0x45444741) /* EDGA */
#define VALUE_CONTRABROKER_ROUTED_TO_EDGX                        UINT64_C(0x45444758) /* EDGX */
#define VALUE_CONTRABROKER_ROUTED_TO_MIAX_PEARL_EQUITIES         UINT64_C(0x4550524c) /* EPRL */
#define VALUE_CONTRABROKER_ROUTED_TO_IEX                         UINT64_C(0x49455847) /* IEXG */
#define VALUE_CONTRABROKER_ROUTED_TO_LONG_TERM_STOCK_EXCHANGE    UINT64_C(0x4c545345) /* LTSE */
#define VALUE_CONTRABROKER_ROUTED_TO_MEMBERS_EXCHANGE            UINT64_C(0x4d454d58) /* MEMX */
#define VALUE_CONTRABROKER_ROUTED_TO_NYSE_AMERICAN               UINT64_C(0x58415345) /* XASE */
#define VALUE_CONTRABROKER_ROUTED_TO_NASDAQ_BX                   UINT64_C(0x58424f53) /* XBOS */
#define VALUE_CONTRABROKER_ROUTED_TO_NYSE_CHICAGO                UINT64_C(0x58434849) /* XCHI */
#define VALUE_CONTRABROKER_ROUTED_TO_NYSE_NATIONAL               UINT64_C(0x58434953) /* XCIS */
#define VALUE_CONTRABROKER_ROUTED_TO_NASDAQ_STOCK_MARKET         UINT64_C(0x584e4153) /* XNAS */
#define VALUE_CONTRABROKER_ROUTED_TO_NYSE                        UINT64_C(0x584e5953) /* XNYS */
#define VALUE_CONTRABROKER_ROUTED_TO_NASDAQ_PSX                  UINT64_C(0x58505358) /* XPSX */
#define VALUE_CONTRABROKER_ROUTED_TO_NON_REG_NMS_PROTECTED_VENUE UINT64_C(0x6f666658) /* offX */

/* ExecRestatementReason (378) */
#define VALUE_EXECRESTATEMENTREASON_PARTIAL_DECLINE_OF_ORDERQTY 5

/* CxlRejResponseTo (434) */
#define VALUE_CXLREJRESPONSETO_ORDER_CANCEL_REQUEST         1
#define VALUE_CXLREJRESPONSETO_ORDER_CANCEL_REPLACE_REQUEST 2
#define VALUE_CXLREJRESPONSETO_QUOTE                        3

/* AIQStrategy (7928) */
#define VALUE_AIQSTRATEGY_USE_PORT_DEFAULT                     '*'
#define VALUE_AIQSTRATEGY_0                                    '0'
#define VALUE_AIQSTRATEGY_MATCH_ANY_LEVEL_DECREMENT_BOTH       '1'
#define VALUE_AIQSTRATEGY_MATCH_ANY_LEVEL_CANCEL_OLDEST        '2'
#define VALUE_AIQSTRATEGY_MATCH_ANY_LEVEL_CANCEL_NEWEST        '4'
#define VALUE_AIQSTRATEGY_MATCH_ANY_LEVEL_USE_REMOVER          '5'
#define VALUE_AIQSTRATEGY_FIRM_LEVEL_DECREMENT_BOTH            'D'
#define VALUE_AIQSTRATEGY_AFFILIATE_LEVEL_DECREMENT_BOTH       'E'
#define VALUE_AIQSTRATEGY_DISABLED                             'N'
#define VALUE_AIQSTRATEGY_FIRM_LEVEL_CANCEL_OLDEST             'O'
#define VALUE_AIQSTRATEGY_AFFILIATE_LEVEL_CANCEL_OLDEST        'P'
#define VALUE_AIQSTRATEGY_FIRM_LEVEL_USE_REMOVER               'R'
#define VALUE_AIQSTRATEGY_AFFILIATE_LEVEL_USE_REMOVER          'S'
#define VALUE_AIQSTRATEGY_FIRM_LEVEL_CANCEL_NEWEST             'W'
#define VALUE_AIQSTRATEGY_AFFILIATE_LEVEL_CANCEL_NEWEST        'X'
#define VALUE_AIQSTRATEGY_FIRM_LEVEL_DECREMENT_BOTH_NO_DETAILS 'Y'
#define VALUE_AIQSTRATEGY_Z                                    'Z'
#define VALUE_AIQSTRATEGY_ORGANIZATION_LEVEL_DECREMENT_BOTH    'd'
#define VALUE_AIQSTRATEGY_ORGANIZATION_LEVEL_CANCEL_OLDEST     'o'
#define VALUE_AIQSTRATEGY_ORGANIZATION_LEVEL_USE_REMOVER       'r'
#define VALUE_AIQSTRATEGY_ORGANIZATION_LEVEL_CANCEL_NEWEST     'w'
#define VALUE_AIQSTRATEGY_X79                                  'y'

/* DisplayInst (9140) */
#define VALUE_DISPLAYINST_ATTRIBUTABLE_PRICE_TO_DISPLAY            'A'
#define VALUE_DISPLAYINST_M_ELO_AND_CONTINUOUS_BOOK_MIDPOINT       'B'
#define VALUE_DISPLAYINST_IMBALANCE_ONLY                           'I'
#define VALUE_DISPLAYINST_L                                        'L'
#define VALUE_DISPLAYINST_MID_POINT_PEG_TAG_18_MUST_BE_N           'M'
#define VALUE_DISPLAYINST_NON_DISPLAY_REQUIRED_FOR_MIDPOINT_ORDERS 'N'
#define VALUE_DISPLAYINST_RETAIL_ORDER_TYPE_1                      'O'
#define VALUE_DISPLAYINST_POST_ONLY                                'P'
#define VALUE_DISPLAYINST_RETAIL_PRICE_IMPROVEMENT_ORDER           'Q'
#define VALUE_DISPLAYINST_RETAIL_ORDER_TYPE_2                      'T'
#define VALUE_DISPLAYINST_MID_POINT_PEG_POST_ONLY                  'W'
#define VALUE_DISPLAYINST_ANONYMOUS_PRICE_TO_COMPLY                'Y'
#define VALUE_DISPLAYINST_DIRECT_LISTING_CAPITAL_RAISE             'd'
#define VALUE_DISPLAYINST_MID_POINT_PEG_AND_TRADE_NOW              'm'
#define VALUE_DISPLAYINST_NON_DISPLAY_AND_TRADE_NOW                'n'

/* CrossTradeFlag (9355) */
#define VALUE_CROSSTRADEFLAG_EXTENDED_TRADING_CLOSE 'A'
#define VALUE_CROSSTRADEFLAG_CLOSING_CROSS          'C'
#define VALUE_CROSSTRADEFLAG_EXTENDED_LIFE          'E'
#define VALUE_CROSSTRADEFLAG_OPENING_CROSS          'O'

/* DisplayExecInst (9391) */
#define VALUE_DISPLAYEXECINST_INAV_PEG    'I'
#define VALUE_DISPLAYEXECINST_MID_PEG     'M'
#define VALUE_DISPLAYEXECINST_MARKET_PEG  'P'
#define VALUE_DISPLAYEXECINST_QUOTING_PEG 'Q'
#define VALUE_DISPLAYEXECINST_PRIMARY_PEG 'R'

/* MarketabilityInstructions (9395) */
#define VALUE_MARKETABILITYINSTRUCTIONS_NONE 0

/* LiquidityFlag (9882) */
#define VALUE_LIQUIDITYFLAG_ADDED_IN_THE_PRE_MARKET                '2'
#define VALUE_LIQUIDITYFLAG_REMOVED_IN_THE_PRE_MARKET              '3'
#define VALUE_LIQUIDITYFLAG_5                                      '5'
#define VALUE_LIQUIDITYFLAG_7                                      '7'
#define VALUE_LIQUIDITYFLAG_8                                      '8'
#define VALUE_LIQUIDITYFLAG_9                                      '9'
#define VALUE_LIQUIDITYFLAG_ADDED                                  'A'
#define VALUE_LIQUIDITYFLAG_ROUTED_TO_BX                           'B'
#define VALUE_LIQUIDITYFLAG_CLOSING_CROSS                          'C'
#define VALUE_LIQUIDITYFLAG_DOT                                    'D'
#define VALUE_LIQUIDITYFLAG_NYSE_OTHER                             'E'
#define VALUE_LIQUIDITYFLAG_OPENING_TRADE_ON_NYSE                  'F'
#define VALUE_LIQUIDITYFLAG_ON_CLOSE_ORDER_ON_NYSE                 'G'
#define VALUE_LIQUIDITYFLAG_HALT_IPO_CROSS                         'H'
#define VALUE_LIQUIDITYFLAG_NON_DISPLAYED_ADDING_LIQUIDITY         'J'
#define VALUE_LIQUIDITYFLAG_HALT_CROSS                             'K'
#define VALUE_LIQUIDITYFLAG_CLOSING_CROSS_IMBALANCE_ONLY           'L'
#define VALUE_LIQUIDITYFLAG_OPEN_CROSS_IMBALANCE_ONLY              'M'
#define VALUE_LIQUIDITYFLAG_PASSIVE_MIDPOINT_EXECUTION             'N'
#define VALUE_LIQUIDITYFLAG_OPEN_CROSS                             'O'
#define VALUE_LIQUIDITYFLAG_ROUTED_TO_PSX                          'P'
#define VALUE_LIQUIDITYFLAG_REMOVED                                'R'
#define VALUE_LIQUIDITYFLAG_ODD_LOT_EXECUTION_ON_NYSE              'S'
#define VALUE_LIQUIDITYFLAG_T                                      'T'
#define VALUE_LIQUIDITYFLAG_ADDED_LIQUIDITY_ON_NYSE                'U'
#define VALUE_LIQUIDITYFLAG_ADDED_POST_ONLY                        'W'
#define VALUE_LIQUIDITYFLAG_ROUTED                                 'X'
#define VALUE_LIQUIDITYFLAG_RE_ROUTED_BY_NYSE                      'Y'
#define VALUE_LIQUIDITYFLAG_X64                                    'd'
#define VALUE_LIQUIDITYFLAG_X65                                    'e'
#define VALUE_LIQUIDITYFLAG_X66                                    'f'
#define VALUE_LIQUIDITYFLAG_EXTENDED_TRADING_CLOSE_EXECUTION       'i'
#define VALUE_LIQUIDITYFLAG_X6A                                    'j'
#define VALUE_LIQUIDITYFLAG_ADDED_LIQUIDITY_VIA_A_MIDPOINT_ORDER   'k'
#define VALUE_LIQUIDITYFLAG_REMOVED_LIQUIDITY_AT_A_MIDPOINT        'm'
#define VALUE_LIQUIDITYFLAG_MIDPOINT_EXTENDED_LIFE_ORDER_EXECUTION 'n'
#define VALUE_LIQUIDITYFLAG_RETAIL_ORDER_REMOVES_RPI_LIQUIDITY     'r'
#define VALUE_LIQUIDITYFLAG_X74                                    't'
#define VALUE_LIQUIDITYFLAG_X75                                    'u'
#define VALUE_LIQUIDITYFLAG_X76                                    'v'
#define VALUE_LIQUIDITYFLAG_X77                                    'w'

/* CustomerType (20006) */
#define VALUE_CUSTOMERTYPE_NOT_A_RETAIL_DESIGNATED_ORDER_DEFAULT 'N'
#define VALUE_CUSTOMERTYPE_RETAIL_DESIGNATED_ORDER               'R'

/* PurgeRequestType (22202) */
#define VALUE_PURGEREQUESTTYPE_CANCEL_ORDERS 1
#define VALUE_PURGEREQUESTTYPE_DISABLE_MPID  2
#define VALUE_PURGEREQUESTTYPE_ENABLE_MPID   3

static int hf_nsmequities_orderentry_account;
static int hf_nsmequities_orderentry_avgpx;
static int hf_nsmequities_orderentry_beginseqno;
static int hf_nsmequities_orderentry_beginstring;
static int hf_nsmequities_orderentry_bodylength;
static int hf_nsmequities_orderentry_checksum;
static int hf_nsmequities_orderentry_clordid;
static int hf_nsmequities_orderentry_cumqty;
static int hf_nsmequities_orderentry_endseqno;
static int hf_nsmequities_orderentry_execid;
static int hf_nsmequities_orderentry_execinst;
static int hf_nsmequities_orderentry_execrefid;
static int hf_nsmequities_orderentry_exectranstype;
static int hf_nsmequities_orderentry_handlinst;
static int hf_nsmequities_orderentry_lastpx;
static int hf_nsmequities_orderentry_lastshares;
static int hf_nsmequities_orderentry_msgseqnum;
static int hf_nsmequities_orderentry_msgtype;
static int hf_nsmequities_orderentry_newseqno;
static int hf_nsmequities_orderentry_orderid;
static int hf_nsmequities_orderentry_orderqty;
static int hf_nsmequities_orderentry_ordstatus;
static int hf_nsmequities_orderentry_ordtype;
static int hf_nsmequities_orderentry_origclordid;
static int hf_nsmequities_orderentry_possdupflag;
static int hf_nsmequities_orderentry_price;
static int hf_nsmequities_orderentry_refseqnum;
static int hf_nsmequities_orderentry_rule80a;
static int hf_nsmequities_orderentry_sendercompid;
static int hf_nsmequities_orderentry_sendersubid;
static int hf_nsmequities_orderentry_sendingtime;
static int hf_nsmequities_orderentry_side;
static int hf_nsmequities_orderentry_symbol;
static int hf_nsmequities_orderentry_targetcompid;
static int hf_nsmequities_orderentry_targetsubid;
static int hf_nsmequities_orderentry_text;
static int hf_nsmequities_orderentry_timeinforce;
static int hf_nsmequities_orderentry_transacttime;
static int hf_nsmequities_orderentry_settlmnttyp;
static int hf_nsmequities_orderentry_futsettdate;
static int hf_nsmequities_orderentry_tradedate;
static int hf_nsmequities_orderentry_execbroker;
static int hf_nsmequities_orderentry_rawdatalength;
static int hf_nsmequities_orderentry_rawdata;
static int hf_nsmequities_orderentry_possresend;
static int hf_nsmequities_orderentry_encryptmethod;
static int hf_nsmequities_orderentry_cxlrejreason;
static int hf_nsmequities_orderentry_ordrejreason;
static int hf_nsmequities_orderentry_heartbtint;
static int hf_nsmequities_orderentry_clientid;
static int hf_nsmequities_orderentry_minqty;
static int hf_nsmequities_orderentry_maxfloor;
static int hf_nsmequities_orderentry_testreqid;
static int hf_nsmequities_orderentry_locatereqd;
static int hf_nsmequities_orderentry_origsendingtime;
static int hf_nsmequities_orderentry_gapfillflag;
static int hf_nsmequities_orderentry_expiretime;
static int hf_nsmequities_orderentry_resetseqnumflag;
static int hf_nsmequities_orderentry_exectype;
static int hf_nsmequities_orderentry_leavesqty;
static int hf_nsmequities_orderentry_pegdifference;
static int hf_nsmequities_orderentry_reftagid;
static int hf_nsmequities_orderentry_refmsgtype;
static int hf_nsmequities_orderentry_sessionrejectreason;
static int hf_nsmequities_orderentry_contrabroker;
static int hf_nsmequities_orderentry_execrestatementreason;
static int hf_nsmequities_orderentry_nocontrabrokers;
static int hf_nsmequities_orderentry_cxlrejresponseto;
static int hf_nsmequities_orderentry_rejectreason;
static int hf_nsmequities_orderentry_lastliquidityind;
static int hf_nsmequities_orderentry_aiqstrategy;
static int hf_nsmequities_orderentry_displayrange;
static int hf_nsmequities_orderentry_displayinst;
static int hf_nsmequities_orderentry_crosstradeflag;
static int hf_nsmequities_orderentry_displayexecinst;
static int hf_nsmequities_orderentry_displayprice;
static int hf_nsmequities_orderentry_marketabilityinstructions;
static int hf_nsmequities_orderentry_displaypegdifference;
static int hf_nsmequities_orderentry_liquidityflag;
static int hf_nsmequities_orderentry_customertype;
static int hf_nsmequities_orderentry_intradayindicativeprice;
static int hf_nsmequities_orderentry_groupid;
static int hf_nsmequities_orderentry_locatebroker;
static int hf_nsmequities_orderentry_purgerequesttype;
static int hf_nsmequities_orderentry_purgerequestresponse;
static int hf_nsmequities_orderentry_extendedreasoncode;
static int hf_nsmequities_orderentry_aiqgroupid;

static int hf_nsmequities_orderentry_checksum_status;
static int hf_nsmequities_orderentry_expected_sequence;
static int hf_nsmequities_orderentry_invalid_value;
static int hf_nsmequities_orderentry_undefined_field;
static int hf_nsmequities_orderentry_malformed_field;
static int hf_nsmequities_orderentry_continuation;

static int ett_nsmequities_orderentry;
static int ett_nsmequities_orderentry_group;
static int ett_nsmequities_orderentry_entry;

static expert_field ei_nsmequities_orderentry_field_malformed;
static expert_field ei_nsmequities_orderentry_field_required;
static expert_field ei_nsmequities_orderentry_field_repeated;
static expert_field ei_nsmequities_orderentry_field_undefined;
static expert_field ei_nsmequities_orderentry_field_order;
static expert_field ei_nsmequities_orderentry_value_empty;
static expert_field ei_nsmequities_orderentry_value_invalid;
static expert_field ei_nsmequities_orderentry_value_unlisted;
static expert_field ei_nsmequities_orderentry_value_long;
static expert_field ei_nsmequities_orderentry_group_count;
static expert_field ei_nsmequities_orderentry_data_length;
static expert_field ei_nsmequities_orderentry_body_length;
static expert_field ei_nsmequities_orderentry_checksum;
static expert_field ei_nsmequities_orderentry_message_unknown;
static expert_field ei_nsmequities_orderentry_message_side;
static expert_field ei_nsmequities_orderentry_sequence_gap;
static expert_field ei_nsmequities_orderentry_sequence_low;
static expert_field ei_nsmequities_orderentry_sequence_duplicate;
static expert_field ei_nsmequities_orderentry_sequence_reset;
static expert_field ei_nsmequities_orderentry_sequence_lowered;

/* Preferences */
static bool nsmequities_orderentry_desegment = true;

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

static int nsmequities_orderentry_assume_role = ROLE_RESOLVE;
static unsigned nsmequities_orderentry_acceptor_port = 0;
static bool nsmequities_orderentry_swap_sides = false;

static const enum_val_t nsmequities_orderentry_assume_role_vals[] = {
    { "resolve", "Resolve from the conversation", ROLE_RESOLVE },
    { "initiator", "Initiator (Client)", ROLE_INITIATOR },
    { "acceptor", "Acceptor (Exchange)", ROLE_ACCEPTOR },
    { NULL, NULL, 0 }
};

static const true_false_string nsmequities_orderentry_flag_tfs = { "Yes", "No" };

static const value_string nsmequities_orderentry_exectranstype_vals[] = {
    { VALUE_EXECTRANSTYPE_NEW, "New" },
    { VALUE_EXECTRANSTYPE_CANCEL, "Cancel" },
    { VALUE_EXECTRANSTYPE_CORRECT, "Correct" },
    { 0, NULL }
};

static const value_string nsmequities_orderentry_handlinst_vals[] = {
    { VALUE_HANDLINST_1, "Automated Execution, Private, No Broker Intervention" },
    { 0, NULL }
};

static const value_string nsmequities_orderentry_ordstatus_vals[] = {
    { VALUE_ORDSTATUS_NEW, "New" },
    { VALUE_ORDSTATUS_PARTIAL_FILL, "Partial Fill" },
    { VALUE_ORDSTATUS_FILLED, "Filled" },
    { VALUE_ORDSTATUS_CANCELED, "Canceled" },
    { VALUE_ORDSTATUS_REPLACED, "Replaced" },
    { VALUE_ORDSTATUS_PENDING_CANCEL, "Pending Cancel" },
    { VALUE_ORDSTATUS_REJECTED, "Rejected" },
    { VALUE_ORDSTATUS_PENDING_NEW, "Pending New" },
    { 0, NULL }
};

static const value_string nsmequities_orderentry_ordtype_vals[] = {
    { VALUE_ORDTYPE_MARKET, "Market" },
    { VALUE_ORDTYPE_LIMIT, "Limit" },
    { VALUE_ORDTYPE_PEGGED, "Pegged" },
    { 0, NULL }
};

static const value_string nsmequities_orderentry_side_vals[] = {
    { VALUE_SIDE_BUY, "Buy" },
    { VALUE_SIDE_SELL, "Sell" },
    { VALUE_SIDE_SELL_SHORT, "Sell Short" },
    { VALUE_SIDE_SELL_SHORT_EXEMPT, "Sell Short Exempt" },
    { 0, NULL }
};

static const value_string nsmequities_orderentry_timeinforce_vals[] = {
    { VALUE_TIMEINFORCE_MARKET_HOURS_DAY, "Market Hours (Day)" },
    { VALUE_TIMEINFORCE_1, "Extended Hours Order" },
    { VALUE_TIMEINFORCE_ON_OPEN, "On Open" },
    { VALUE_TIMEINFORCE_IMMEDIATE_OR_CANCEL, "Immediate or Cancel" },
    { VALUE_TIMEINFORCE_5, "Extended Hours Order" },
    { VALUE_TIMEINFORCE_GOOD_TILL_TIME, "Good Till Time" },
    { VALUE_TIMEINFORCE_ON_CLOSE, "On Close" },
    { VALUE_TIMEINFORCE_A, "Extended Hours Order" },
    { VALUE_TIMEINFORCE_EXTENDED_TRADING_CLOSE, "Extended Trading Close" },
    { 0, NULL }
};

static const val64_string nsmequities_orderentry_cxlrejreason_vals[] = {
    { VALUE_CXLREJREASON_TOO_LATE_TO_CANCEL, "Too Late to Cancel" },
    { VALUE_CXLREJREASON_UNKNOWN_ORDER, "Unknown Order" },
    { 0, NULL }
};

static const val64_string nsmequities_orderentry_ordrejreason_vals[] = {
    { VALUE_ORDREJREASON_BROKER_OPTION, "Broker option" },
    { VALUE_ORDREJREASON_UNKNOWN_SYMBOL, "Unknown symbol" },
    { VALUE_ORDREJREASON_EXCHANGE_CLOSED, "Exchange closed" },
    { VALUE_ORDREJREASON_ORDER_EXCEEDS_LIMIT, "Order exceeds limit" },
    { VALUE_ORDREJREASON_TOO_LATE_TO_ENTER, "Too late to enter" },
    { VALUE_ORDREJREASON_UNKNOWN_ORDER, "Unknown Order" },
    { VALUE_ORDREJREASON_DUPLICATE_ORDER_E_G, "Duplicate Order (e.g" },
    { VALUE_ORDREJREASON_7, "Duplicate of a verbally communicated order" },
    { VALUE_ORDREJREASON_STALE_ORDER, "Stale Order" },
    { 0, NULL }
};

static const true_false_string nsmequities_orderentry_locatereqd_tfs = {
    "Broker responsible for locating",
    "Broker not required to locate"
};

static const value_string nsmequities_orderentry_exectype_vals[] = {
    { VALUE_EXECTYPE_NEW, "New" },
    { VALUE_EXECTYPE_PARTIAL_FILL, "Partial Fill" },
    { VALUE_EXECTYPE_FILLED, "Filled" },
    { VALUE_EXECTYPE_CANCELED, "Canceled" },
    { VALUE_EXECTYPE_REPLACED, "Replaced" },
    { VALUE_EXECTYPE_PENDING_CANCEL, "Pending Cancel" },
    { VALUE_EXECTYPE_REJECTED, "Rejected" },
    { VALUE_EXECTYPE_PENDING_NEW, "Pending New" },
    { VALUE_EXECTYPE_RESTATED, "Restated" },
    { 0, NULL }
};

static const val64_string nsmequities_orderentry_execrestatementreason_vals[] = {
    { VALUE_EXECRESTATEMENTREASON_PARTIAL_DECLINE_OF_ORDERQTY, "Partial Decline of OrderQty" },
    { 0, NULL }
};

static const val64_string nsmequities_orderentry_cxlrejresponseto_vals[] = {
    { VALUE_CXLREJRESPONSETO_ORDER_CANCEL_REQUEST, "Order Cancel Request" },
    { VALUE_CXLREJRESPONSETO_ORDER_CANCEL_REPLACE_REQUEST, "Order Cancel/Replace Request" },
    { VALUE_CXLREJRESPONSETO_QUOTE, "Quote" },
    { 0, NULL }
};

static const value_string nsmequities_orderentry_aiqstrategy_vals[] = {
    { VALUE_AIQSTRATEGY_USE_PORT_DEFAULT, "Use port default" },
    { VALUE_AIQSTRATEGY_0, "Match Any Level: Decrement Both No Details" },
    { VALUE_AIQSTRATEGY_MATCH_ANY_LEVEL_DECREMENT_BOTH, "Match Any Level: Decrement Both" },
    { VALUE_AIQSTRATEGY_MATCH_ANY_LEVEL_CANCEL_OLDEST, "Match Any Level: Cancel Oldest" },
    { VALUE_AIQSTRATEGY_MATCH_ANY_LEVEL_CANCEL_NEWEST, "Match Any Level: Cancel Newest" },
    { VALUE_AIQSTRATEGY_MATCH_ANY_LEVEL_USE_REMOVER, "Match Any Level: Use Remover" },
    { VALUE_AIQSTRATEGY_FIRM_LEVEL_DECREMENT_BOTH, "Firm Level: Decrement Both" },
    { VALUE_AIQSTRATEGY_AFFILIATE_LEVEL_DECREMENT_BOTH, "Affiliate Level: Decrement Both" },
    { VALUE_AIQSTRATEGY_DISABLED, "Disabled" },
    { VALUE_AIQSTRATEGY_FIRM_LEVEL_CANCEL_OLDEST, "Firm Level: Cancel Oldest" },
    { VALUE_AIQSTRATEGY_AFFILIATE_LEVEL_CANCEL_OLDEST, "Affiliate Level: Cancel Oldest" },
    { VALUE_AIQSTRATEGY_FIRM_LEVEL_USE_REMOVER, "Firm Level: Use Remover" },
    { VALUE_AIQSTRATEGY_AFFILIATE_LEVEL_USE_REMOVER, "Affiliate Level: Use Remover" },
    { VALUE_AIQSTRATEGY_FIRM_LEVEL_CANCEL_NEWEST, "Firm Level: Cancel Newest" },
    { VALUE_AIQSTRATEGY_AFFILIATE_LEVEL_CANCEL_NEWEST, "Affiliate Level: Cancel Newest" },
    { VALUE_AIQSTRATEGY_FIRM_LEVEL_DECREMENT_BOTH_NO_DETAILS, "Firm Level: Decrement Both No Details" },
    { VALUE_AIQSTRATEGY_Z, "Affiliate Level: Decrement Both No Details" },
    { VALUE_AIQSTRATEGY_ORGANIZATION_LEVEL_DECREMENT_BOTH, "Organization Level: Decrement Both" },
    { VALUE_AIQSTRATEGY_ORGANIZATION_LEVEL_CANCEL_OLDEST, "Organization Level: Cancel Oldest" },
    { VALUE_AIQSTRATEGY_ORGANIZATION_LEVEL_USE_REMOVER, "Organization Level: Use Remover" },
    { VALUE_AIQSTRATEGY_ORGANIZATION_LEVEL_CANCEL_NEWEST, "Organization Level: Cancel Newest" },
    { VALUE_AIQSTRATEGY_X79, "Organization Level: Decrement Both No Details" },
    { 0, NULL }
};

static const value_string nsmequities_orderentry_displayinst_vals[] = {
    { VALUE_DISPLAYINST_ATTRIBUTABLE_PRICE_TO_DISPLAY, "Attributable - Price to Display" },
    { VALUE_DISPLAYINST_M_ELO_AND_CONTINUOUS_BOOK_MIDPOINT, "M-ELO and Continuous Book Midpoint" },
    { VALUE_DISPLAYINST_IMBALANCE_ONLY, "Imbalance Only" },
    { VALUE_DISPLAYINST_L, "Post-Only and Attributable - Price to Display" },
    { VALUE_DISPLAYINST_MID_POINT_PEG_TAG_18_MUST_BE_N, "Mid-Point Peg (tag 18 must be N)" },
    { VALUE_DISPLAYINST_NON_DISPLAY_REQUIRED_FOR_MIDPOINT_ORDERS, "Non-Display (required for midpoint orders)" },
    { VALUE_DISPLAYINST_RETAIL_ORDER_TYPE_1, "Retail Order Type 1" },
    { VALUE_DISPLAYINST_POST_ONLY, "Post-Only" },
    { VALUE_DISPLAYINST_RETAIL_PRICE_IMPROVEMENT_ORDER, "Retail Price Improvement Order" },
    { VALUE_DISPLAYINST_RETAIL_ORDER_TYPE_2, "Retail Order Type 2" },
    { VALUE_DISPLAYINST_MID_POINT_PEG_POST_ONLY, "Mid-Point Peg Post Only" },
    { VALUE_DISPLAYINST_ANONYMOUS_PRICE_TO_COMPLY, "Anonymous - Price to Comply" },
    { VALUE_DISPLAYINST_DIRECT_LISTING_CAPITAL_RAISE, "Direct Listing Capital Raise" },
    { VALUE_DISPLAYINST_MID_POINT_PEG_AND_TRADE_NOW, "Mid-Point Peg and Trade Now" },
    { VALUE_DISPLAYINST_NON_DISPLAY_AND_TRADE_NOW, "Non-Display and Trade Now" },
    { 0, NULL }
};

static const value_string nsmequities_orderentry_crosstradeflag_vals[] = {
    { VALUE_CROSSTRADEFLAG_EXTENDED_TRADING_CLOSE, "Extended Trading Close" },
    { VALUE_CROSSTRADEFLAG_CLOSING_CROSS, "Closing Cross" },
    { VALUE_CROSSTRADEFLAG_EXTENDED_LIFE, "Extended Life" },
    { VALUE_CROSSTRADEFLAG_OPENING_CROSS, "Opening Cross" },
    { 0, NULL }
};

static const value_string nsmequities_orderentry_displayexecinst_vals[] = {
    { VALUE_DISPLAYEXECINST_INAV_PEG, "INAV Peg" },
    { VALUE_DISPLAYEXECINST_MID_PEG, "Mid Peg" },
    { VALUE_DISPLAYEXECINST_MARKET_PEG, "Market Peg" },
    { VALUE_DISPLAYEXECINST_QUOTING_PEG, "Quoting Peg" },
    { VALUE_DISPLAYEXECINST_PRIMARY_PEG, "Primary Peg" },
    { 0, NULL }
};

static const val64_string nsmequities_orderentry_marketabilityinstructions_vals[] = {
    { VALUE_MARKETABILITYINSTRUCTIONS_NONE, "None" },
    { 0, NULL }
};

static const value_string nsmequities_orderentry_liquidityflag_vals[] = {
    { VALUE_LIQUIDITYFLAG_ADDED_IN_THE_PRE_MARKET, "Added in the Pre-Market" },
    { VALUE_LIQUIDITYFLAG_REMOVED_IN_THE_PRE_MARKET, "Removed in the Pre-Market" },
    { VALUE_LIQUIDITYFLAG_5, "Displayed, Liquidity-Adding Order Improves the NBBO in the Pre-Market" },
    { VALUE_LIQUIDITYFLAG_7, "Displayed, Liquidity-Adding Order Improves the NBBO" },
    { VALUE_LIQUIDITYFLAG_8, "Displayed, Liquidity-Adding Order Sets the QBBO While Joining the NBBO" },
    { VALUE_LIQUIDITYFLAG_9, "Non-Displayed Adding Liquidity in the Pre-Market" },
    { VALUE_LIQUIDITYFLAG_ADDED, "Added" },
    { VALUE_LIQUIDITYFLAG_ROUTED_TO_BX, "Routed to BX" },
    { VALUE_LIQUIDITYFLAG_CLOSING_CROSS, "Closing Cross" },
    { VALUE_LIQUIDITYFLAG_DOT, "DOT" },
    { VALUE_LIQUIDITYFLAG_NYSE_OTHER, "NYSE Other" },
    { VALUE_LIQUIDITYFLAG_OPENING_TRADE_ON_NYSE, "Opening Trade (on NYSE)" },
    { VALUE_LIQUIDITYFLAG_ON_CLOSE_ORDER_ON_NYSE, "On-Close Order (on NYSE)" },
    { VALUE_LIQUIDITYFLAG_HALT_IPO_CROSS, "Halt/IPO Cross" },
    { VALUE_LIQUIDITYFLAG_NON_DISPLAYED_ADDING_LIQUIDITY, "Non-Displayed Adding Liquidity" },
    { VALUE_LIQUIDITYFLAG_HALT_CROSS, "Halt Cross" },
    { VALUE_LIQUIDITYFLAG_CLOSING_CROSS_IMBALANCE_ONLY, "Closing Cross (imbalance-only)" },
    { VALUE_LIQUIDITYFLAG_OPEN_CROSS_IMBALANCE_ONLY, "Open Cross (imbalance-only)" },
    { VALUE_LIQUIDITYFLAG_PASSIVE_MIDPOINT_EXECUTION, "Passive Midpoint Execution" },
    { VALUE_LIQUIDITYFLAG_OPEN_CROSS, "Open Cross" },
    { VALUE_LIQUIDITYFLAG_ROUTED_TO_PSX, "Routed to PSX" },
    { VALUE_LIQUIDITYFLAG_REMOVED, "Removed" },
    { VALUE_LIQUIDITYFLAG_ODD_LOT_EXECUTION_ON_NYSE, "Odd Lot Execution (on NYSE)" },
    { VALUE_LIQUIDITYFLAG_T, "Executed in Open, Close, or Re-open on ARCA" },
    { VALUE_LIQUIDITYFLAG_ADDED_LIQUIDITY_ON_NYSE, "Added Liquidity (on NYSE)" },
    { VALUE_LIQUIDITYFLAG_ADDED_POST_ONLY, "Added Post-Only" },
    { VALUE_LIQUIDITYFLAG_ROUTED, "Routed" },
    { VALUE_LIQUIDITYFLAG_RE_ROUTED_BY_NYSE, "Re-Routed by NYSE" },
    { VALUE_LIQUIDITYFLAG_X64, "Retail Designated Execution That Removed Liquidity" },
    { VALUE_LIQUIDITYFLAG_X65, "Retail Designated Execution That Added Displayed Liquidity" },
    { VALUE_LIQUIDITYFLAG_X66, "Retail Designated Execution That Added Non-Displayed Liquidity" },
    { VALUE_LIQUIDITYFLAG_EXTENDED_TRADING_CLOSE_EXECUTION, "Extended Trading Close Execution" },
    { VALUE_LIQUIDITYFLAG_X6A, "RPI (Retail Price Improving) Order Provides Liquidity" },
    { VALUE_LIQUIDITYFLAG_ADDED_LIQUIDITY_VIA_A_MIDPOINT_ORDER, "Added Liquidity via a Midpoint Order" },
    { VALUE_LIQUIDITYFLAG_REMOVED_LIQUIDITY_AT_A_MIDPOINT, "Removed Liquidity at a Midpoint" },
    { VALUE_LIQUIDITYFLAG_MIDPOINT_EXTENDED_LIFE_ORDER_EXECUTION, "Midpoint Extended Life Order Execution" },
    { VALUE_LIQUIDITYFLAG_RETAIL_ORDER_REMOVES_RPI_LIQUIDITY, "Retail Order Removes RPI Liquidity" },
    { VALUE_LIQUIDITYFLAG_X74, "Retail Order Removes Price Improving Non-Displayed Liquidity Other Than RPI Liquidity" },
    { VALUE_LIQUIDITYFLAG_X75, "Added Non-Displayed Liquidity via a Reserve Order" },
    { VALUE_LIQUIDITYFLAG_X76, "MIDP Order Executed on Away NMS Protected Market Center" },
    { VALUE_LIQUIDITYFLAG_X77, "MIDP Order Executed on Off-Exchange Venue" },
    { 0, NULL }
};

static const value_string nsmequities_orderentry_customertype_vals[] = {
    { VALUE_CUSTOMERTYPE_NOT_A_RETAIL_DESIGNATED_ORDER_DEFAULT, "Not a retail designated order (default)" },
    { VALUE_CUSTOMERTYPE_RETAIL_DESIGNATED_ORDER, "Retail designated order" },
    { 0, NULL }
};

static const val64_string nsmequities_orderentry_purgerequesttype_vals[] = {
    { VALUE_PURGEREQUESTTYPE_CANCEL_ORDERS, "Cancel orders" },
    { VALUE_PURGEREQUESTTYPE_DISABLE_MPID, "Disable MPID" },
    { VALUE_PURGEREQUESTTYPE_ENABLE_MPID, "Enable MPID" },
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

    message->field = proto_tree_add_item(message->tree, hf_nsmequities_orderentry_malformed_field, message->tvb, offset, next - offset, ENC_NA);

    /* The last field of a message cut short is not malformed */
    if (message->whole || soh != NULL) {
        expert_add_info(message->pinfo, message->field, &ei_nsmequities_orderentry_field_malformed);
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
    message->field = proto_tree_add_string_format(message->tree, hf_nsmequities_orderentry_invalid_value, message->tvb, field->value, field->length,
        value, "%s: %s", proto_registrar_get_name(hf), value);

    if (field->length == 0) {
        expert_add_info(message->pinfo, message->field, &ei_nsmequities_orderentry_value_empty);
    } else {
        expert_add_info(message->pinfo, message->field, &ei_nsmequities_orderentry_value_invalid);
    }
}

static void
add_text(fix_message *message, int hf, const fix_field *field)
{
    message->number = 0;
    message->field = proto_tree_add_item(message->tree, hf, message->tvb, field->value, field->length, ENC_UTF_8);

    if (field->length == 0) {
        expert_add_info(message->pinfo, message->field, &ei_nsmequities_orderentry_value_empty);
    }
}

static void
add_data(fix_message *message, int hf, const fix_field *field)
{
    message->number = 0;
    message->field = proto_tree_add_item(message->tree, hf, message->tvb, field->value, field->length, ENC_NA);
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
        expert_add_info(message->pinfo, message->field, &ei_nsmequities_orderentry_value_unlisted);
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
        expert_add_info(message->pinfo, message->field, &ei_nsmequities_orderentry_field_repeated);
    }

    seen[index / 64] |= SEEN_BIT(index);
}

/* Say a required field is missing */
static void
add_missing(fix_message *message, proto_item *item, int hf)
{
    expert_add_info_format(message->pinfo, item, &ei_nsmequities_orderentry_field_required, "Required field is missing: %s", proto_registrar_get_name(hf));
}

/* ExecInst (18) */
static const char *
name_execinst_field(const fix_message *message, const fix_field *field)
{
    switch (pack_value(message, field)) {
    case VALUE_EXECINST_TRADE_NOW: return "Trade Now";
    case VALUE_EXECINST_INAV_PEGGING: return "INAV Pegging";
    case VALUE_EXECINST_MIDPOINT_PEG: return "Midpoint Peg";
    case VALUE_EXECINST_NO_PEG: return "No Peg";
    case VALUE_EXECINST_MARKET_PEG: return "Market Peg";
    case VALUE_EXECINST_QUOTING_PEG_MARKET_MAKERS_ONLY: return "Quoting Peg (market makers only)";
    case VALUE_EXECINST_PRIMARY_PEG: return "Primary Peg";
    case VALUE_EXECINST_TRADE_NOW_OPT_OUT: return "Trade Now Opt-Out";
    case VALUE_EXECINST_INTERMARKET_SWEEP_ORDER_ISO: return "InterMarket Sweep Order (ISO)";
    default: break;
    }

    return NULL;
}

static void
add_execinst_field(fix_message *message, const fix_field *field)
{
    const int end = field->value + field->length;
    fix_field code = *field;

    add_text(message, hf_nsmequities_orderentry_execinst, field);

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
    if (!add_character(message, hf_nsmequities_orderentry_exectranstype, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_EXECTRANSTYPE_NEW:
    case VALUE_EXECTRANSTYPE_CANCEL:
    case VALUE_EXECTRANSTYPE_CORRECT:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_nsmequities_orderentry_value_unlisted);
        break;
    }
}

/* HandlInst (21) */
static void
add_handlinst_field(fix_message *message, const fix_field *field)
{
    if (!add_character(message, hf_nsmequities_orderentry_handlinst, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_HANDLINST_1:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_nsmequities_orderentry_value_unlisted);
        break;
    }
}

/* OrdStatus (39) */
static void
add_ordstatus_field(fix_message *message, const fix_field *field)
{
    if (!add_character(message, hf_nsmequities_orderentry_ordstatus, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_ORDSTATUS_NEW:
    case VALUE_ORDSTATUS_PARTIAL_FILL:
    case VALUE_ORDSTATUS_FILLED:
    case VALUE_ORDSTATUS_CANCELED:
    case VALUE_ORDSTATUS_REPLACED:
    case VALUE_ORDSTATUS_PENDING_CANCEL:
    case VALUE_ORDSTATUS_REJECTED:
    case VALUE_ORDSTATUS_PENDING_NEW:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_nsmequities_orderentry_value_unlisted);
        break;
    }
}

/* OrdType (40) */
static void
add_ordtype_field(fix_message *message, const fix_field *field)
{
    if (!add_character(message, hf_nsmequities_orderentry_ordtype, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_ORDTYPE_MARKET:
    case VALUE_ORDTYPE_LIMIT:
    case VALUE_ORDTYPE_PEGGED:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_nsmequities_orderentry_value_unlisted);
        break;
    }
}

/* Side (54) */
static void
add_side_field(fix_message *message, const fix_field *field)
{
    if (!add_character(message, hf_nsmequities_orderentry_side, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_SIDE_BUY:
    case VALUE_SIDE_SELL:
    case VALUE_SIDE_SELL_SHORT:
    case VALUE_SIDE_SELL_SHORT_EXEMPT:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_nsmequities_orderentry_value_unlisted);
        break;
    }
}

/* TimeInForce (59) */
static void
add_timeinforce_field(fix_message *message, const fix_field *field)
{
    if (!add_character(message, hf_nsmequities_orderentry_timeinforce, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_TIMEINFORCE_MARKET_HOURS_DAY:
    case VALUE_TIMEINFORCE_1:
    case VALUE_TIMEINFORCE_ON_OPEN:
    case VALUE_TIMEINFORCE_IMMEDIATE_OR_CANCEL:
    case VALUE_TIMEINFORCE_5:
    case VALUE_TIMEINFORCE_GOOD_TILL_TIME:
    case VALUE_TIMEINFORCE_ON_CLOSE:
    case VALUE_TIMEINFORCE_A:
    case VALUE_TIMEINFORCE_EXTENDED_TRADING_CLOSE:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_nsmequities_orderentry_value_unlisted);
        break;
    }
}

/* CxlRejReason (102) */
static void
add_cxlrejreason_field(fix_message *message, const fix_field *field)
{
    if (!add_signed(message, hf_nsmequities_orderentry_cxlrejreason, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_CXLREJREASON_TOO_LATE_TO_CANCEL:
    case VALUE_CXLREJREASON_UNKNOWN_ORDER:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_nsmequities_orderentry_value_unlisted);
        break;
    }
}

/* OrdRejReason (103) */
static void
add_ordrejreason_field(fix_message *message, const fix_field *field)
{
    if (!add_signed(message, hf_nsmequities_orderentry_ordrejreason, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_ORDREJREASON_BROKER_OPTION:
    case VALUE_ORDREJREASON_UNKNOWN_SYMBOL:
    case VALUE_ORDREJREASON_EXCHANGE_CLOSED:
    case VALUE_ORDREJREASON_ORDER_EXCEEDS_LIMIT:
    case VALUE_ORDREJREASON_TOO_LATE_TO_ENTER:
    case VALUE_ORDREJREASON_UNKNOWN_ORDER:
    case VALUE_ORDREJREASON_DUPLICATE_ORDER_E_G:
    case VALUE_ORDREJREASON_7:
    case VALUE_ORDREJREASON_STALE_ORDER:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_nsmequities_orderentry_value_unlisted);
        break;
    }
}

/* ExecType (150) */
static void
add_exectype_field(fix_message *message, const fix_field *field)
{
    if (!add_character(message, hf_nsmequities_orderentry_exectype, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_EXECTYPE_NEW:
    case VALUE_EXECTYPE_PARTIAL_FILL:
    case VALUE_EXECTYPE_FILLED:
    case VALUE_EXECTYPE_CANCELED:
    case VALUE_EXECTYPE_REPLACED:
    case VALUE_EXECTYPE_PENDING_CANCEL:
    case VALUE_EXECTYPE_REJECTED:
    case VALUE_EXECTYPE_PENDING_NEW:
    case VALUE_EXECTYPE_RESTATED:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_nsmequities_orderentry_value_unlisted);
        break;
    }
}

/* ContraBroker (375) */
static const char *
name_contrabroker_field(const fix_message *message, const fix_field *field)
{
    switch (pack_value(message, field)) {
    case VALUE_CONTRABROKER_ROUTED_TO_24_EXCHANGE: return "Routed to 24 Exchange";
    case VALUE_CONTRABROKER_ROUTED_TO_NYSE_ARCA: return "Routed to NYSE Arca";
    case VALUE_CONTRABROKER_ROUTED_TO_BATS: return "Routed to BATS";
    case VALUE_CONTRABROKER_ROUTED_TO_BATS_Y: return "Routed to BATS Y";
    case VALUE_CONTRABROKER_ROUTED_TO_EDGA: return "Routed to EDGA";
    case VALUE_CONTRABROKER_ROUTED_TO_EDGX: return "Routed to EDGX";
    case VALUE_CONTRABROKER_ROUTED_TO_MIAX_PEARL_EQUITIES: return "Routed to MIAX PEARL Equities";
    case VALUE_CONTRABROKER_ROUTED_TO_IEX: return "Routed to IEX";
    case VALUE_CONTRABROKER_ROUTED_TO_LONG_TERM_STOCK_EXCHANGE: return "Routed to Long Term Stock Exchange";
    case VALUE_CONTRABROKER_ROUTED_TO_MEMBERS_EXCHANGE: return "Routed to Members Exchange";
    case VALUE_CONTRABROKER_ROUTED_TO_NYSE_AMERICAN: return "Routed to NYSE American";
    case VALUE_CONTRABROKER_ROUTED_TO_NASDAQ_BX: return "Routed to Nasdaq BX";
    case VALUE_CONTRABROKER_ROUTED_TO_NYSE_CHICAGO: return "Routed to NYSE Chicago";
    case VALUE_CONTRABROKER_ROUTED_TO_NYSE_NATIONAL: return "Routed to NYSE National";
    case VALUE_CONTRABROKER_ROUTED_TO_NASDAQ_STOCK_MARKET: return "Routed to Nasdaq Stock Market";
    case VALUE_CONTRABROKER_ROUTED_TO_NYSE: return "Routed to NYSE";
    case VALUE_CONTRABROKER_ROUTED_TO_NASDAQ_PSX: return "Routed to Nasdaq PSX";
    case VALUE_CONTRABROKER_ROUTED_TO_NON_REG_NMS_PROTECTED_VENUE: return "Routed to non-Reg NMS protected venue";
    default: break;
    }

    return NULL;
}

static void
add_contrabroker_field(fix_message *message, const fix_field *field)
{
    add_text(message, hf_nsmequities_orderentry_contrabroker, field);
    name_value(message, name_contrabroker_field(message, field));
}

/* ExecRestatementReason (378) */
static void
add_execrestatementreason_field(fix_message *message, const fix_field *field)
{
    if (!add_signed(message, hf_nsmequities_orderentry_execrestatementreason, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_EXECRESTATEMENTREASON_PARTIAL_DECLINE_OF_ORDERQTY:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_nsmequities_orderentry_value_unlisted);
        break;
    }
}

/* CxlRejResponseTo (434) */
static void
add_cxlrejresponseto_field(fix_message *message, const fix_field *field)
{
    if (!add_signed(message, hf_nsmequities_orderentry_cxlrejresponseto, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_CXLREJRESPONSETO_ORDER_CANCEL_REQUEST:
    case VALUE_CXLREJRESPONSETO_ORDER_CANCEL_REPLACE_REQUEST:
    case VALUE_CXLREJRESPONSETO_QUOTE:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_nsmequities_orderentry_value_unlisted);
        break;
    }
}

/* AIQStrategy (7928) */
static void
add_aiqstrategy_field(fix_message *message, const fix_field *field)
{
    if (!add_character(message, hf_nsmequities_orderentry_aiqstrategy, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_AIQSTRATEGY_USE_PORT_DEFAULT:
    case VALUE_AIQSTRATEGY_0:
    case VALUE_AIQSTRATEGY_MATCH_ANY_LEVEL_DECREMENT_BOTH:
    case VALUE_AIQSTRATEGY_MATCH_ANY_LEVEL_CANCEL_OLDEST:
    case VALUE_AIQSTRATEGY_MATCH_ANY_LEVEL_CANCEL_NEWEST:
    case VALUE_AIQSTRATEGY_MATCH_ANY_LEVEL_USE_REMOVER:
    case VALUE_AIQSTRATEGY_FIRM_LEVEL_DECREMENT_BOTH:
    case VALUE_AIQSTRATEGY_AFFILIATE_LEVEL_DECREMENT_BOTH:
    case VALUE_AIQSTRATEGY_DISABLED:
    case VALUE_AIQSTRATEGY_FIRM_LEVEL_CANCEL_OLDEST:
    case VALUE_AIQSTRATEGY_AFFILIATE_LEVEL_CANCEL_OLDEST:
    case VALUE_AIQSTRATEGY_FIRM_LEVEL_USE_REMOVER:
    case VALUE_AIQSTRATEGY_AFFILIATE_LEVEL_USE_REMOVER:
    case VALUE_AIQSTRATEGY_FIRM_LEVEL_CANCEL_NEWEST:
    case VALUE_AIQSTRATEGY_AFFILIATE_LEVEL_CANCEL_NEWEST:
    case VALUE_AIQSTRATEGY_FIRM_LEVEL_DECREMENT_BOTH_NO_DETAILS:
    case VALUE_AIQSTRATEGY_Z:
    case VALUE_AIQSTRATEGY_ORGANIZATION_LEVEL_DECREMENT_BOTH:
    case VALUE_AIQSTRATEGY_ORGANIZATION_LEVEL_CANCEL_OLDEST:
    case VALUE_AIQSTRATEGY_ORGANIZATION_LEVEL_USE_REMOVER:
    case VALUE_AIQSTRATEGY_ORGANIZATION_LEVEL_CANCEL_NEWEST:
    case VALUE_AIQSTRATEGY_X79:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_nsmequities_orderentry_value_unlisted);
        break;
    }
}

/* DisplayInst (9140) */
static void
add_displayinst_field(fix_message *message, const fix_field *field)
{
    if (!add_character(message, hf_nsmequities_orderentry_displayinst, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_DISPLAYINST_ATTRIBUTABLE_PRICE_TO_DISPLAY:
    case VALUE_DISPLAYINST_M_ELO_AND_CONTINUOUS_BOOK_MIDPOINT:
    case VALUE_DISPLAYINST_IMBALANCE_ONLY:
    case VALUE_DISPLAYINST_L:
    case VALUE_DISPLAYINST_MID_POINT_PEG_TAG_18_MUST_BE_N:
    case VALUE_DISPLAYINST_NON_DISPLAY_REQUIRED_FOR_MIDPOINT_ORDERS:
    case VALUE_DISPLAYINST_RETAIL_ORDER_TYPE_1:
    case VALUE_DISPLAYINST_POST_ONLY:
    case VALUE_DISPLAYINST_RETAIL_PRICE_IMPROVEMENT_ORDER:
    case VALUE_DISPLAYINST_RETAIL_ORDER_TYPE_2:
    case VALUE_DISPLAYINST_MID_POINT_PEG_POST_ONLY:
    case VALUE_DISPLAYINST_ANONYMOUS_PRICE_TO_COMPLY:
    case VALUE_DISPLAYINST_DIRECT_LISTING_CAPITAL_RAISE:
    case VALUE_DISPLAYINST_MID_POINT_PEG_AND_TRADE_NOW:
    case VALUE_DISPLAYINST_NON_DISPLAY_AND_TRADE_NOW:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_nsmequities_orderentry_value_unlisted);
        break;
    }
}

/* CrossTradeFlag (9355) */
static void
add_crosstradeflag_field(fix_message *message, const fix_field *field)
{
    if (!add_character(message, hf_nsmequities_orderentry_crosstradeflag, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_CROSSTRADEFLAG_EXTENDED_TRADING_CLOSE:
    case VALUE_CROSSTRADEFLAG_CLOSING_CROSS:
    case VALUE_CROSSTRADEFLAG_EXTENDED_LIFE:
    case VALUE_CROSSTRADEFLAG_OPENING_CROSS:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_nsmequities_orderentry_value_unlisted);
        break;
    }
}

/* DisplayExecInst (9391) */
static void
add_displayexecinst_field(fix_message *message, const fix_field *field)
{
    if (!add_character(message, hf_nsmequities_orderentry_displayexecinst, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_DISPLAYEXECINST_INAV_PEG:
    case VALUE_DISPLAYEXECINST_MID_PEG:
    case VALUE_DISPLAYEXECINST_MARKET_PEG:
    case VALUE_DISPLAYEXECINST_QUOTING_PEG:
    case VALUE_DISPLAYEXECINST_PRIMARY_PEG:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_nsmequities_orderentry_value_unlisted);
        break;
    }
}

/* MarketabilityInstructions (9395) */
static void
add_marketabilityinstructions_field(fix_message *message, const fix_field *field)
{
    if (!add_signed(message, hf_nsmequities_orderentry_marketabilityinstructions, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_MARKETABILITYINSTRUCTIONS_NONE:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_nsmequities_orderentry_value_unlisted);
        break;
    }
}

/* LiquidityFlag (9882) */
static void
add_liquidityflag_field(fix_message *message, const fix_field *field)
{
    if (!add_character(message, hf_nsmequities_orderentry_liquidityflag, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_LIQUIDITYFLAG_ADDED_IN_THE_PRE_MARKET:
    case VALUE_LIQUIDITYFLAG_REMOVED_IN_THE_PRE_MARKET:
    case VALUE_LIQUIDITYFLAG_5:
    case VALUE_LIQUIDITYFLAG_7:
    case VALUE_LIQUIDITYFLAG_8:
    case VALUE_LIQUIDITYFLAG_9:
    case VALUE_LIQUIDITYFLAG_ADDED:
    case VALUE_LIQUIDITYFLAG_ROUTED_TO_BX:
    case VALUE_LIQUIDITYFLAG_CLOSING_CROSS:
    case VALUE_LIQUIDITYFLAG_DOT:
    case VALUE_LIQUIDITYFLAG_NYSE_OTHER:
    case VALUE_LIQUIDITYFLAG_OPENING_TRADE_ON_NYSE:
    case VALUE_LIQUIDITYFLAG_ON_CLOSE_ORDER_ON_NYSE:
    case VALUE_LIQUIDITYFLAG_HALT_IPO_CROSS:
    case VALUE_LIQUIDITYFLAG_NON_DISPLAYED_ADDING_LIQUIDITY:
    case VALUE_LIQUIDITYFLAG_HALT_CROSS:
    case VALUE_LIQUIDITYFLAG_CLOSING_CROSS_IMBALANCE_ONLY:
    case VALUE_LIQUIDITYFLAG_OPEN_CROSS_IMBALANCE_ONLY:
    case VALUE_LIQUIDITYFLAG_PASSIVE_MIDPOINT_EXECUTION:
    case VALUE_LIQUIDITYFLAG_OPEN_CROSS:
    case VALUE_LIQUIDITYFLAG_ROUTED_TO_PSX:
    case VALUE_LIQUIDITYFLAG_REMOVED:
    case VALUE_LIQUIDITYFLAG_ODD_LOT_EXECUTION_ON_NYSE:
    case VALUE_LIQUIDITYFLAG_T:
    case VALUE_LIQUIDITYFLAG_ADDED_LIQUIDITY_ON_NYSE:
    case VALUE_LIQUIDITYFLAG_ADDED_POST_ONLY:
    case VALUE_LIQUIDITYFLAG_ROUTED:
    case VALUE_LIQUIDITYFLAG_RE_ROUTED_BY_NYSE:
    case VALUE_LIQUIDITYFLAG_X64:
    case VALUE_LIQUIDITYFLAG_X65:
    case VALUE_LIQUIDITYFLAG_X66:
    case VALUE_LIQUIDITYFLAG_EXTENDED_TRADING_CLOSE_EXECUTION:
    case VALUE_LIQUIDITYFLAG_X6A:
    case VALUE_LIQUIDITYFLAG_ADDED_LIQUIDITY_VIA_A_MIDPOINT_ORDER:
    case VALUE_LIQUIDITYFLAG_REMOVED_LIQUIDITY_AT_A_MIDPOINT:
    case VALUE_LIQUIDITYFLAG_MIDPOINT_EXTENDED_LIFE_ORDER_EXECUTION:
    case VALUE_LIQUIDITYFLAG_RETAIL_ORDER_REMOVES_RPI_LIQUIDITY:
    case VALUE_LIQUIDITYFLAG_X74:
    case VALUE_LIQUIDITYFLAG_X75:
    case VALUE_LIQUIDITYFLAG_X76:
    case VALUE_LIQUIDITYFLAG_X77:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_nsmequities_orderentry_value_unlisted);
        break;
    }
}

/* CustomerType (20006) */
static void
add_customertype_field(fix_message *message, const fix_field *field)
{
    if (!add_character(message, hf_nsmequities_orderentry_customertype, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_CUSTOMERTYPE_NOT_A_RETAIL_DESIGNATED_ORDER_DEFAULT:
    case VALUE_CUSTOMERTYPE_RETAIL_DESIGNATED_ORDER:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_nsmequities_orderentry_value_unlisted);
        break;
    }
}

/* PurgeRequestType (22202) */
static void
add_purgerequesttype_field(fix_message *message, const fix_field *field)
{
    if (!add_signed(message, hf_nsmequities_orderentry_purgerequesttype, field)) {
        return;
    }

    switch (message->number) {
    case VALUE_PURGEREQUESTTYPE_CANCEL_ORDERS:
    case VALUE_PURGEREQUESTTYPE_DISABLE_MPID:
    case VALUE_PURGEREQUESTTYPE_ENABLE_MPID:
        break;
    default:
        expert_add_info(message->pinfo, message->field, &ei_nsmequities_orderentry_value_unlisted);
        break;
    }
}

/* Show a field its message does not have, as it was sent */
static void
add_undefined(fix_message *message, const fix_field *field)
{
    const char *value = (const char *)tvb_get_string_enc(message->pinfo->pool, message->tvb, field->value, field->length, ENC_UTF_8);

    message->number = 0;
    message->field = proto_tree_add_string_format(message->tree, hf_nsmequities_orderentry_undefined_field, message->tvb, field->start, field->next - field->start,
        value, "Undefined (%u): %s", field->tag, value);

    expert_add_info(message->pinfo, message->field, &ei_nsmequities_orderentry_field_undefined);
}

/* Add the data the length field just read counts, returning the offset past it; data may hold an SOH */
static int
add_counted(fix_message *message, int hf, uint32_t tag, int offset)
{
    const uint64_t length = message->number;
    proto_item *counter = message->field;
    fix_field field;

    if (read_field(message, offset, &field) && field.tag == tag
        && length < (uint64_t)(message->end - field.value) && message->data[field.value + (int)length] == SOH) {
        field.length = (int)length;
        add_data(message, hf, &field);
        return field.value + field.length + 1;
    }

    expert_add_info(message->pinfo, counter, &ei_nsmequities_orderentry_data_length);
    return offset;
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

    add_text(message, hf_nsmequities_orderentry_msgtype, &field);
    proto_item_append_text(message->field, " (%s)", name);

    return field.next;
}

/* Header of a message the Client sends */
static int
dissect_client_header(fix_message *message, int offset, const char *name)
{
    enum {
        SEEN_MSGSEQNUM,
        SEEN_SENDERCOMPID,
        SEEN_TARGETCOMPID,
        SEEN_SENDINGTIME,
        SEEN_SENDERSUBID,
        SEEN_TARGETSUBID,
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
        case TAG_MSGSEQNUM:
            add_unsigned(message, hf_nsmequities_orderentry_msgseqnum, &field);
            message->sequence = message->number;
            message->sequence_item = message->field;
            mark_field(message, seen, SEEN_MSGSEQNUM);
            break;
        case TAG_SENDERCOMPID:
            add_text(message, hf_nsmequities_orderentry_sendercompid, &field);
            mark_field(message, seen, SEEN_SENDERCOMPID);
            break;
        case TAG_TARGETCOMPID:
            add_text(message, hf_nsmequities_orderentry_targetcompid, &field);
            mark_field(message, seen, SEEN_TARGETCOMPID);
            break;
        case TAG_SENDINGTIME:
            add_timestamp(message, hf_nsmequities_orderentry_sendingtime, &field);
            mark_field(message, seen, SEEN_SENDINGTIME);
            break;
        case TAG_SENDERSUBID:
            add_text(message, hf_nsmequities_orderentry_sendersubid, &field);
            mark_field(message, seen, SEEN_SENDERSUBID);
            break;
        case TAG_TARGETSUBID:
            add_text(message, hf_nsmequities_orderentry_targetsubid, &field);
            mark_field(message, seen, SEEN_TARGETSUBID);
            break;
        case TAG_POSSDUPFLAG:
            add_boolean(message, hf_nsmequities_orderentry_possdupflag, &field);
            message->duplicate = message->number != 0;
            mark_field(message, seen, SEEN_POSSDUPFLAG);
            break;
        case TAG_POSSRESEND:
            add_boolean(message, hf_nsmequities_orderentry_possresend, &field);
            mark_field(message, seen, SEEN_POSSRESEND);
            break;
        case TAG_ORIGSENDINGTIME:
            add_timestamp(message, hf_nsmequities_orderentry_origsendingtime, &field);
            mark_field(message, seen, SEEN_ORIGSENDINGTIME);
            break;
        default:
            offset = field.start;
            more = false;
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_MSGSEQNUM) |
        SEEN_BIT(SEEN_SENDERCOMPID) |
        SEEN_BIT(SEEN_TARGETCOMPID) |
        SEEN_BIT(SEEN_SENDINGTIME);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_MSGSEQNUM)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_msgseqnum);
        }
        if (!is_seen(seen, SEEN_SENDERCOMPID)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_sendercompid);
        }
        if (!is_seen(seen, SEEN_TARGETCOMPID)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_targetcompid);
        }
        if (!is_seen(seen, SEEN_SENDINGTIME)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_sendingtime);
        }
    }

    return offset;
}

/* Header of a message the Exchange sends */
static int
dissect_exchange_header(fix_message *message, int offset, const char *name)
{
    enum {
        SEEN_MSGSEQNUM,
        SEEN_SENDERCOMPID,
        SEEN_TARGETCOMPID,
        SEEN_SENDINGTIME,
        SEEN_SENDERSUBID,
        SEEN_TARGETSUBID,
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
        case TAG_MSGSEQNUM:
            add_unsigned(message, hf_nsmequities_orderentry_msgseqnum, &field);
            message->sequence = message->number;
            message->sequence_item = message->field;
            mark_field(message, seen, SEEN_MSGSEQNUM);
            break;
        case TAG_SENDERCOMPID:
            add_text(message, hf_nsmequities_orderentry_sendercompid, &field);
            mark_field(message, seen, SEEN_SENDERCOMPID);
            break;
        case TAG_TARGETCOMPID:
            add_text(message, hf_nsmequities_orderentry_targetcompid, &field);
            mark_field(message, seen, SEEN_TARGETCOMPID);
            break;
        case TAG_SENDINGTIME:
            add_timestamp(message, hf_nsmequities_orderentry_sendingtime, &field);
            mark_field(message, seen, SEEN_SENDINGTIME);
            break;
        case TAG_SENDERSUBID:
            add_text(message, hf_nsmequities_orderentry_sendersubid, &field);
            mark_field(message, seen, SEEN_SENDERSUBID);
            break;
        case TAG_TARGETSUBID:
            add_text(message, hf_nsmequities_orderentry_targetsubid, &field);
            mark_field(message, seen, SEEN_TARGETSUBID);
            break;
        case TAG_POSSDUPFLAG:
            add_boolean(message, hf_nsmequities_orderentry_possdupflag, &field);
            message->duplicate = message->number != 0;
            mark_field(message, seen, SEEN_POSSDUPFLAG);
            break;
        case TAG_POSSRESEND:
            add_boolean(message, hf_nsmequities_orderentry_possresend, &field);
            mark_field(message, seen, SEEN_POSSRESEND);
            break;
        case TAG_ORIGSENDINGTIME:
            add_timestamp(message, hf_nsmequities_orderentry_origsendingtime, &field);
            mark_field(message, seen, SEEN_ORIGSENDINGTIME);
            break;
        default:
            offset = field.start;
            more = false;
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_MSGSEQNUM) |
        SEEN_BIT(SEEN_SENDERCOMPID) |
        SEEN_BIT(SEEN_TARGETCOMPID) |
        SEEN_BIT(SEEN_SENDINGTIME);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_MSGSEQNUM)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_msgseqnum);
        }
        if (!is_seen(seen, SEEN_SENDERCOMPID)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_sendercompid);
        }
        if (!is_seen(seen, SEEN_TARGETCOMPID)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_targetcompid);
        }
        if (!is_seen(seen, SEEN_SENDINGTIME)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_sendingtime);
        }
    }

    return offset;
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
            add_text(message, hf_nsmequities_orderentry_testreqid, &field);
            mark_field(message, seen, SEEN_TESTREQID);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }
}

/* Logon (A), sent by the Client */
static void
dissect_client_logon(fix_message *message, int offset)
{
    enum {
        SEEN_ENCRYPTMETHOD,
        SEEN_HEARTBTINT,
        SEEN_RESETSEQNUMFLAG,
        SEEN_RAWDATALENGTH,
        SEEN_RAWDATA
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_client_header(message, offset, "Logon");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_ENCRYPTMETHOD:
            add_signed(message, hf_nsmequities_orderentry_encryptmethod, &field);
            mark_field(message, seen, SEEN_ENCRYPTMETHOD);
            break;
        case TAG_HEARTBTINT:
            add_signed(message, hf_nsmequities_orderentry_heartbtint, &field);
            mark_field(message, seen, SEEN_HEARTBTINT);
            break;
        case TAG_RESETSEQNUMFLAG:
            add_boolean(message, hf_nsmequities_orderentry_resetseqnumflag, &field);
            message->reset = message->number != 0;
            mark_field(message, seen, SEEN_RESETSEQNUMFLAG);
            break;
        case TAG_RAWDATALENGTH:
            add_unsigned(message, hf_nsmequities_orderentry_rawdatalength, &field);
            mark_field(message, seen, SEEN_RAWDATALENGTH);
            offset = add_counted(message, hf_nsmequities_orderentry_rawdata, TAG_RAWDATA, offset);
            break;
        case TAG_RAWDATA:
            add_data(message, hf_nsmequities_orderentry_rawdata, &field);
            mark_field(message, seen, SEEN_RAWDATA);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_ENCRYPTMETHOD) |
        SEEN_BIT(SEEN_HEARTBTINT);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_ENCRYPTMETHOD)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_encryptmethod);
        }
        if (!is_seen(seen, SEEN_HEARTBTINT)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_heartbtint);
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
            add_text(message, hf_nsmequities_orderentry_text, &field);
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
        SEEN_HANDLINST,
        SEEN_SYMBOL,
        SEEN_SIDE,
        SEEN_GROUPID,
        SEEN_ORDERQTY,
        SEEN_ORDTYPE,
        SEEN_PRICE,
        SEEN_CLIENTID,
        SEEN_EXECBROKER,
        SEEN_ACCOUNT,
        SEEN_SETTLMNTTYP,
        SEEN_FUTSETTDATE,
        SEEN_EXECINST,
        SEEN_DISPLAYINST,
        SEEN_MINQTY,
        SEEN_MAXFLOOR,
        SEEN_LOCATEREQD,
        SEEN_TIMEINFORCE,
        SEEN_RULE80A,
        SEEN_PEGDIFFERENCE,
        SEEN_TEXT,
        SEEN_EXPIRETIME,
        SEEN_MARKETABILITYINSTRUCTIONS,
        SEEN_DISPLAYRANGE,
        SEEN_DISPLAYEXECINST,
        SEEN_DISPLAYPRICE,
        SEEN_DISPLAYPEGDIFFERENCE,
        SEEN_CROSSTRADEFLAG,
        SEEN_CUSTOMERTYPE,
        SEEN_LOCATEBROKER,
        SEEN_AIQSTRATEGY,
        SEEN_AIQGROUPID
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_client_header(message, offset, "NewOrderSingle");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_CLORDID:
            add_text(message, hf_nsmequities_orderentry_clordid, &field);
            mark_field(message, seen, SEEN_CLORDID);
            break;
        case TAG_HANDLINST:
            add_handlinst_field(message, &field);
            mark_field(message, seen, SEEN_HANDLINST);
            break;
        case TAG_SYMBOL:
            add_text(message, hf_nsmequities_orderentry_symbol, &field);
            mark_field(message, seen, SEEN_SYMBOL);
            break;
        case TAG_SIDE:
            add_side_field(message, &field);
            mark_field(message, seen, SEEN_SIDE);
            break;
        case TAG_GROUPID:
            add_signed(message, hf_nsmequities_orderentry_groupid, &field);
            mark_field(message, seen, SEEN_GROUPID);
            break;
        case TAG_ORDERQTY:
            add_decimal(message, hf_nsmequities_orderentry_orderqty, &field);
            mark_field(message, seen, SEEN_ORDERQTY);
            break;
        case TAG_ORDTYPE:
            add_ordtype_field(message, &field);
            mark_field(message, seen, SEEN_ORDTYPE);
            break;
        case TAG_PRICE:
            add_decimal(message, hf_nsmequities_orderentry_price, &field);
            mark_field(message, seen, SEEN_PRICE);
            break;
        case TAG_CLIENTID:
            add_text(message, hf_nsmequities_orderentry_clientid, &field);
            mark_field(message, seen, SEEN_CLIENTID);
            break;
        case TAG_EXECBROKER:
            add_text(message, hf_nsmequities_orderentry_execbroker, &field);
            mark_field(message, seen, SEEN_EXECBROKER);
            break;
        case TAG_ACCOUNT:
            add_text(message, hf_nsmequities_orderentry_account, &field);
            mark_field(message, seen, SEEN_ACCOUNT);
            break;
        case TAG_SETTLMNTTYP:
            add_character(message, hf_nsmequities_orderentry_settlmnttyp, &field);
            mark_field(message, seen, SEEN_SETTLMNTTYP);
            break;
        case TAG_FUTSETTDATE:
            add_text(message, hf_nsmequities_orderentry_futsettdate, &field);
            mark_field(message, seen, SEEN_FUTSETTDATE);
            break;
        case TAG_EXECINST:
            add_execinst_field(message, &field);
            mark_field(message, seen, SEEN_EXECINST);
            break;
        case TAG_DISPLAYINST:
            add_displayinst_field(message, &field);
            mark_field(message, seen, SEEN_DISPLAYINST);
            break;
        case TAG_MINQTY:
            add_decimal(message, hf_nsmequities_orderentry_minqty, &field);
            mark_field(message, seen, SEEN_MINQTY);
            break;
        case TAG_MAXFLOOR:
            add_decimal(message, hf_nsmequities_orderentry_maxfloor, &field);
            mark_field(message, seen, SEEN_MAXFLOOR);
            break;
        case TAG_LOCATEREQD:
            add_boolean(message, hf_nsmequities_orderentry_locatereqd, &field);
            mark_field(message, seen, SEEN_LOCATEREQD);
            break;
        case TAG_TIMEINFORCE:
            add_timeinforce_field(message, &field);
            mark_field(message, seen, SEEN_TIMEINFORCE);
            break;
        case TAG_RULE80A:
            add_character(message, hf_nsmequities_orderentry_rule80a, &field);
            mark_field(message, seen, SEEN_RULE80A);
            break;
        case TAG_PEGDIFFERENCE:
            add_decimal(message, hf_nsmequities_orderentry_pegdifference, &field);
            mark_field(message, seen, SEEN_PEGDIFFERENCE);
            break;
        case TAG_TEXT:
            add_text(message, hf_nsmequities_orderentry_text, &field);
            mark_field(message, seen, SEEN_TEXT);
            break;
        case TAG_EXPIRETIME:
            add_timestamp(message, hf_nsmequities_orderentry_expiretime, &field);
            mark_field(message, seen, SEEN_EXPIRETIME);
            break;
        case TAG_MARKETABILITYINSTRUCTIONS:
            add_marketabilityinstructions_field(message, &field);
            mark_field(message, seen, SEEN_MARKETABILITYINSTRUCTIONS);
            break;
        case TAG_DISPLAYRANGE:
            add_decimal(message, hf_nsmequities_orderentry_displayrange, &field);
            mark_field(message, seen, SEEN_DISPLAYRANGE);
            break;
        case TAG_DISPLAYEXECINST:
            add_displayexecinst_field(message, &field);
            mark_field(message, seen, SEEN_DISPLAYEXECINST);
            break;
        case TAG_DISPLAYPRICE:
            add_decimal(message, hf_nsmequities_orderentry_displayprice, &field);
            mark_field(message, seen, SEEN_DISPLAYPRICE);
            break;
        case TAG_DISPLAYPEGDIFFERENCE:
            add_decimal(message, hf_nsmequities_orderentry_displaypegdifference, &field);
            mark_field(message, seen, SEEN_DISPLAYPEGDIFFERENCE);
            break;
        case TAG_CROSSTRADEFLAG:
            add_crosstradeflag_field(message, &field);
            mark_field(message, seen, SEEN_CROSSTRADEFLAG);
            break;
        case TAG_CUSTOMERTYPE:
            add_customertype_field(message, &field);
            mark_field(message, seen, SEEN_CUSTOMERTYPE);
            break;
        case TAG_LOCATEBROKER:
            add_text(message, hf_nsmequities_orderentry_locatebroker, &field);
            mark_field(message, seen, SEEN_LOCATEBROKER);
            break;
        case TAG_AIQSTRATEGY:
            add_aiqstrategy_field(message, &field);
            mark_field(message, seen, SEEN_AIQSTRATEGY);
            break;
        case TAG_AIQGROUPID:
            add_text(message, hf_nsmequities_orderentry_aiqgroupid, &field);
            mark_field(message, seen, SEEN_AIQGROUPID);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_CLORDID) |
        SEEN_BIT(SEEN_HANDLINST) |
        SEEN_BIT(SEEN_SYMBOL) |
        SEEN_BIT(SEEN_SIDE) |
        SEEN_BIT(SEEN_ORDERQTY) |
        SEEN_BIT(SEEN_ORDTYPE);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_CLORDID)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_clordid);
        }
        if (!is_seen(seen, SEEN_HANDLINST)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_handlinst);
        }
        if (!is_seen(seen, SEEN_SYMBOL)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_symbol);
        }
        if (!is_seen(seen, SEEN_SIDE)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_side);
        }
        if (!is_seen(seen, SEEN_ORDERQTY)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_orderqty);
        }
        if (!is_seen(seen, SEEN_ORDTYPE)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_ordtype);
        }
    }
}

/* OrderCancelReplaceRequest (G), sent by the Client */
static void
dissect_client_ordercancelreplacerequest(fix_message *message, int offset)
{
    enum {
        SEEN_ORIGCLORDID,
        SEEN_CLORDID,
        SEEN_HANDLINST,
        SEEN_SYMBOL,
        SEEN_SIDE,
        SEEN_ORDERQTY,
        SEEN_ORDTYPE,
        SEEN_PRICE,
        SEEN_LOCATEREQD,
        SEEN_ORDERID,
        SEEN_CLIENTID,
        SEEN_EXECINST,
        SEEN_DISPLAYINST,
        SEEN_TIMEINFORCE,
        SEEN_RULE80A,
        SEEN_ACCOUNT,
        SEEN_MINQTY,
        SEEN_MAXFLOOR,
        SEEN_AIQSTRATEGY,
        SEEN_AIQGROUPID
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_client_header(message, offset, "OrderCancelReplaceRequest");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_ORIGCLORDID:
            add_text(message, hf_nsmequities_orderentry_origclordid, &field);
            mark_field(message, seen, SEEN_ORIGCLORDID);
            break;
        case TAG_CLORDID:
            add_text(message, hf_nsmequities_orderentry_clordid, &field);
            mark_field(message, seen, SEEN_CLORDID);
            break;
        case TAG_HANDLINST:
            add_handlinst_field(message, &field);
            mark_field(message, seen, SEEN_HANDLINST);
            break;
        case TAG_SYMBOL:
            add_text(message, hf_nsmequities_orderentry_symbol, &field);
            mark_field(message, seen, SEEN_SYMBOL);
            break;
        case TAG_SIDE:
            add_side_field(message, &field);
            mark_field(message, seen, SEEN_SIDE);
            break;
        case TAG_ORDERQTY:
            add_decimal(message, hf_nsmequities_orderentry_orderqty, &field);
            mark_field(message, seen, SEEN_ORDERQTY);
            break;
        case TAG_ORDTYPE:
            add_ordtype_field(message, &field);
            mark_field(message, seen, SEEN_ORDTYPE);
            break;
        case TAG_PRICE:
            add_decimal(message, hf_nsmequities_orderentry_price, &field);
            mark_field(message, seen, SEEN_PRICE);
            break;
        case TAG_LOCATEREQD:
            add_boolean(message, hf_nsmequities_orderentry_locatereqd, &field);
            mark_field(message, seen, SEEN_LOCATEREQD);
            break;
        case TAG_ORDERID:
            add_text(message, hf_nsmequities_orderentry_orderid, &field);
            mark_field(message, seen, SEEN_ORDERID);
            break;
        case TAG_CLIENTID:
            add_text(message, hf_nsmequities_orderentry_clientid, &field);
            mark_field(message, seen, SEEN_CLIENTID);
            break;
        case TAG_EXECINST:
            add_execinst_field(message, &field);
            mark_field(message, seen, SEEN_EXECINST);
            break;
        case TAG_DISPLAYINST:
            add_displayinst_field(message, &field);
            mark_field(message, seen, SEEN_DISPLAYINST);
            break;
        case TAG_TIMEINFORCE:
            add_timeinforce_field(message, &field);
            mark_field(message, seen, SEEN_TIMEINFORCE);
            break;
        case TAG_RULE80A:
            add_character(message, hf_nsmequities_orderentry_rule80a, &field);
            mark_field(message, seen, SEEN_RULE80A);
            break;
        case TAG_ACCOUNT:
            add_text(message, hf_nsmequities_orderentry_account, &field);
            mark_field(message, seen, SEEN_ACCOUNT);
            break;
        case TAG_MINQTY:
            add_decimal(message, hf_nsmequities_orderentry_minqty, &field);
            mark_field(message, seen, SEEN_MINQTY);
            break;
        case TAG_MAXFLOOR:
            add_decimal(message, hf_nsmequities_orderentry_maxfloor, &field);
            mark_field(message, seen, SEEN_MAXFLOOR);
            break;
        case TAG_AIQSTRATEGY:
            add_aiqstrategy_field(message, &field);
            mark_field(message, seen, SEEN_AIQSTRATEGY);
            break;
        case TAG_AIQGROUPID:
            add_text(message, hf_nsmequities_orderentry_aiqgroupid, &field);
            mark_field(message, seen, SEEN_AIQGROUPID);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_ORIGCLORDID) |
        SEEN_BIT(SEEN_CLORDID) |
        SEEN_BIT(SEEN_HANDLINST) |
        SEEN_BIT(SEEN_SYMBOL) |
        SEEN_BIT(SEEN_SIDE) |
        SEEN_BIT(SEEN_ORDERQTY) |
        SEEN_BIT(SEEN_ORDTYPE);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_ORIGCLORDID)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_origclordid);
        }
        if (!is_seen(seen, SEEN_CLORDID)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_clordid);
        }
        if (!is_seen(seen, SEEN_HANDLINST)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_handlinst);
        }
        if (!is_seen(seen, SEEN_SYMBOL)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_symbol);
        }
        if (!is_seen(seen, SEEN_SIDE)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_side);
        }
        if (!is_seen(seen, SEEN_ORDERQTY)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_orderqty);
        }
        if (!is_seen(seen, SEEN_ORDTYPE)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_ordtype);
        }
    }
}

/* OrderCancelRequest (F), sent by the Client */
static void
dissect_client_ordercancelrequest(fix_message *message, int offset)
{
    enum {
        SEEN_ORIGCLORDID,
        SEEN_CLORDID,
        SEEN_SYMBOL,
        SEEN_SIDE,
        SEEN_ORDERQTY,
        SEEN_ORDERID,
        SEEN_CLIENTID
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_client_header(message, offset, "OrderCancelRequest");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_ORIGCLORDID:
            add_text(message, hf_nsmequities_orderentry_origclordid, &field);
            mark_field(message, seen, SEEN_ORIGCLORDID);
            break;
        case TAG_CLORDID:
            add_text(message, hf_nsmequities_orderentry_clordid, &field);
            mark_field(message, seen, SEEN_CLORDID);
            break;
        case TAG_SYMBOL:
            add_text(message, hf_nsmequities_orderentry_symbol, &field);
            mark_field(message, seen, SEEN_SYMBOL);
            break;
        case TAG_SIDE:
            add_side_field(message, &field);
            mark_field(message, seen, SEEN_SIDE);
            break;
        case TAG_ORDERQTY:
            add_decimal(message, hf_nsmequities_orderentry_orderqty, &field);
            mark_field(message, seen, SEEN_ORDERQTY);
            break;
        case TAG_ORDERID:
            add_text(message, hf_nsmequities_orderentry_orderid, &field);
            mark_field(message, seen, SEEN_ORDERID);
            break;
        case TAG_CLIENTID:
            add_text(message, hf_nsmequities_orderentry_clientid, &field);
            mark_field(message, seen, SEEN_CLIENTID);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_ORIGCLORDID) |
        SEEN_BIT(SEEN_CLORDID) |
        SEEN_BIT(SEEN_SYMBOL) |
        SEEN_BIT(SEEN_SIDE) |
        SEEN_BIT(SEEN_ORDERQTY);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_ORIGCLORDID)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_origclordid);
        }
        if (!is_seen(seen, SEEN_CLORDID)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_clordid);
        }
        if (!is_seen(seen, SEEN_SYMBOL)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_symbol);
        }
        if (!is_seen(seen, SEEN_SIDE)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_side);
        }
        if (!is_seen(seen, SEEN_ORDERQTY)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_orderqty);
        }
    }
}

/* OrderPurgeRequest (PQ), sent by the Client */
static void
dissect_client_orderpurgerequest(fix_message *message, int offset)
{
    enum {
        SEEN_ACCOUNT,
        SEEN_PURGEREQUESTTYPE,
        SEEN_CLIENTID,
        SEEN_SYMBOL,
        SEEN_SIDE,
        SEEN_GROUPID,
        SEEN_CLORDID
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_client_header(message, offset, "OrderPurgeRequest");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_ACCOUNT:
            add_text(message, hf_nsmequities_orderentry_account, &field);
            mark_field(message, seen, SEEN_ACCOUNT);
            break;
        case TAG_PURGEREQUESTTYPE:
            add_purgerequesttype_field(message, &field);
            mark_field(message, seen, SEEN_PURGEREQUESTTYPE);
            break;
        case TAG_CLIENTID:
            add_text(message, hf_nsmequities_orderentry_clientid, &field);
            mark_field(message, seen, SEEN_CLIENTID);
            break;
        case TAG_SYMBOL:
            add_text(message, hf_nsmequities_orderentry_symbol, &field);
            mark_field(message, seen, SEEN_SYMBOL);
            break;
        case TAG_SIDE:
            add_side_field(message, &field);
            mark_field(message, seen, SEEN_SIDE);
            break;
        case TAG_GROUPID:
            add_signed(message, hf_nsmequities_orderentry_groupid, &field);
            mark_field(message, seen, SEEN_GROUPID);
            break;
        case TAG_CLORDID:
            add_text(message, hf_nsmequities_orderentry_clordid, &field);
            mark_field(message, seen, SEEN_CLORDID);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_ACCOUNT) |
        SEEN_BIT(SEEN_PURGEREQUESTTYPE) |
        SEEN_BIT(SEEN_CLIENTID) |
        SEEN_BIT(SEEN_CLORDID);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_ACCOUNT)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_account);
        }
        if (!is_seen(seen, SEEN_PURGEREQUESTTYPE)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_purgerequesttype);
        }
        if (!is_seen(seen, SEEN_CLIENTID)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_clientid);
        }
        if (!is_seen(seen, SEEN_CLORDID)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_clordid);
        }
    }
}

/* Reject (3), sent by the Client */
static void
dissect_client_reject(fix_message *message, int offset)
{
    enum {
        SEEN_REFSEQNUM,
        SEEN_REFTAGID,
        SEEN_REFMSGTYPE,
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
            add_unsigned(message, hf_nsmequities_orderentry_refseqnum, &field);
            mark_field(message, seen, SEEN_REFSEQNUM);
            break;
        case TAG_REFTAGID:
            add_signed(message, hf_nsmequities_orderentry_reftagid, &field);
            mark_field(message, seen, SEEN_REFTAGID);
            break;
        case TAG_REFMSGTYPE:
            add_text(message, hf_nsmequities_orderentry_refmsgtype, &field);
            mark_field(message, seen, SEEN_REFMSGTYPE);
            break;
        case TAG_SESSIONREJECTREASON:
            add_signed(message, hf_nsmequities_orderentry_sessionrejectreason, &field);
            mark_field(message, seen, SEEN_SESSIONREJECTREASON);
            break;
        case TAG_TEXT:
            add_text(message, hf_nsmequities_orderentry_text, &field);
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
            add_missing(message, message->item, hf_nsmequities_orderentry_refseqnum);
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
            add_unsigned(message, hf_nsmequities_orderentry_beginseqno, &field);
            mark_field(message, seen, SEEN_BEGINSEQNO);
            break;
        case TAG_ENDSEQNO:
            add_unsigned(message, hf_nsmequities_orderentry_endseqno, &field);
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
            add_missing(message, message->item, hf_nsmequities_orderentry_beginseqno);
        }
        if (!is_seen(seen, SEEN_ENDSEQNO)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_endseqno);
        }
    }
}

/* SequenceReset (4), sent by the Client */
static void
dissect_client_sequencereset(fix_message *message, int offset)
{
    enum {
        SEEN_GAPFILLFLAG,
        SEEN_NEWSEQNO
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_client_header(message, offset, "SequenceReset");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_GAPFILLFLAG:
            add_boolean(message, hf_nsmequities_orderentry_gapfillflag, &field);
            message->gap_fill = message->number != 0;
            mark_field(message, seen, SEEN_GAPFILLFLAG);
            break;
        case TAG_NEWSEQNO:
            add_unsigned(message, hf_nsmequities_orderentry_newseqno, &field);
            message->new_sequence = message->number;
            mark_field(message, seen, SEEN_NEWSEQNO);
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
            add_missing(message, message->item, hf_nsmequities_orderentry_newseqno);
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
            add_text(message, hf_nsmequities_orderentry_testreqid, &field);
            mark_field(message, seen, SEEN_TESTREQID);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_TESTREQID);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_TESTREQID)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_testreqid);
        }
    }
}

/* ExecutionReport (8), sent by the Exchange */
static void
dissect_exchange_executionreport(fix_message *message, int offset)
{
    enum {
        SEEN_ORDERID,
        SEEN_EXECID,
        SEEN_EXECTRANSTYPE,
        SEEN_EXECBROKER,
        SEEN_EXECTYPE,
        SEEN_ORDSTATUS,
        SEEN_SYMBOL,
        SEEN_SIDE,
        SEEN_GROUPID,
        SEEN_ORDERQTY,
        SEEN_LEAVESQTY,
        SEEN_CUMQTY,
        SEEN_AVGPX,
        SEEN_EXECREFID,
        SEEN_ACCOUNT,
        SEEN_CLORDID,
        SEEN_PRICE,
        SEEN_PEGDIFFERENCE,
        SEEN_CLIENTID,
        SEEN_EXECINST,
        SEEN_DISPLAYINST,
        SEEN_TRADEDATE,
        SEEN_TIMEINFORCE,
        SEEN_ORDTYPE,
        SEEN_TRANSACTTIME,
        SEEN_RULE80A,
        SEEN_LIQUIDITYFLAG,
        SEEN_MAXFLOOR,
        SEEN_CUSTOMERTYPE,
        SEEN_INTRADAYINDICATIVEPRICE,
        SEEN_CONTRABROKER,
        SEEN_NOCONTRABROKERS,
        SEEN_EXTENDEDREASONCODE,
        SEEN_LASTSHARES,
        SEEN_LASTPX,
        SEEN_LASTLIQUIDITYIND,
        SEEN_ORIGCLORDID,
        SEEN_TEXT,
        SEEN_ORDREJREASON,
        SEEN_EXECRESTATEMENTREASON
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_exchange_header(message, offset, "ExecutionReport");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_ORDERID:
            add_text(message, hf_nsmequities_orderentry_orderid, &field);
            mark_field(message, seen, SEEN_ORDERID);
            break;
        case TAG_EXECID:
            add_text(message, hf_nsmequities_orderentry_execid, &field);
            mark_field(message, seen, SEEN_EXECID);
            break;
        case TAG_EXECTRANSTYPE:
            add_exectranstype_field(message, &field);
            mark_field(message, seen, SEEN_EXECTRANSTYPE);
            break;
        case TAG_EXECBROKER:
            add_text(message, hf_nsmequities_orderentry_execbroker, &field);
            mark_field(message, seen, SEEN_EXECBROKER);
            break;
        case TAG_EXECTYPE:
            add_exectype_field(message, &field);
            mark_field(message, seen, SEEN_EXECTYPE);
            break;
        case TAG_ORDSTATUS:
            add_ordstatus_field(message, &field);
            mark_field(message, seen, SEEN_ORDSTATUS);
            break;
        case TAG_SYMBOL:
            add_text(message, hf_nsmequities_orderentry_symbol, &field);
            mark_field(message, seen, SEEN_SYMBOL);
            break;
        case TAG_SIDE:
            add_side_field(message, &field);
            mark_field(message, seen, SEEN_SIDE);
            break;
        case TAG_GROUPID:
            add_signed(message, hf_nsmequities_orderentry_groupid, &field);
            mark_field(message, seen, SEEN_GROUPID);
            break;
        case TAG_ORDERQTY:
            add_decimal(message, hf_nsmequities_orderentry_orderqty, &field);
            mark_field(message, seen, SEEN_ORDERQTY);
            break;
        case TAG_LEAVESQTY:
            add_decimal(message, hf_nsmequities_orderentry_leavesqty, &field);
            mark_field(message, seen, SEEN_LEAVESQTY);
            break;
        case TAG_CUMQTY:
            add_decimal(message, hf_nsmequities_orderentry_cumqty, &field);
            mark_field(message, seen, SEEN_CUMQTY);
            break;
        case TAG_AVGPX:
            add_decimal(message, hf_nsmequities_orderentry_avgpx, &field);
            mark_field(message, seen, SEEN_AVGPX);
            break;
        case TAG_EXECREFID:
            add_text(message, hf_nsmequities_orderentry_execrefid, &field);
            mark_field(message, seen, SEEN_EXECREFID);
            break;
        case TAG_ACCOUNT:
            add_text(message, hf_nsmequities_orderentry_account, &field);
            mark_field(message, seen, SEEN_ACCOUNT);
            break;
        case TAG_CLORDID:
            add_text(message, hf_nsmequities_orderentry_clordid, &field);
            mark_field(message, seen, SEEN_CLORDID);
            break;
        case TAG_PRICE:
            add_decimal(message, hf_nsmequities_orderentry_price, &field);
            mark_field(message, seen, SEEN_PRICE);
            break;
        case TAG_PEGDIFFERENCE:
            add_decimal(message, hf_nsmequities_orderentry_pegdifference, &field);
            mark_field(message, seen, SEEN_PEGDIFFERENCE);
            break;
        case TAG_CLIENTID:
            add_text(message, hf_nsmequities_orderentry_clientid, &field);
            mark_field(message, seen, SEEN_CLIENTID);
            break;
        case TAG_EXECINST:
            add_execinst_field(message, &field);
            mark_field(message, seen, SEEN_EXECINST);
            break;
        case TAG_DISPLAYINST:
            add_displayinst_field(message, &field);
            mark_field(message, seen, SEEN_DISPLAYINST);
            break;
        case TAG_TRADEDATE:
            add_text(message, hf_nsmequities_orderentry_tradedate, &field);
            mark_field(message, seen, SEEN_TRADEDATE);
            break;
        case TAG_TIMEINFORCE:
            add_timeinforce_field(message, &field);
            mark_field(message, seen, SEEN_TIMEINFORCE);
            break;
        case TAG_ORDTYPE:
            add_ordtype_field(message, &field);
            mark_field(message, seen, SEEN_ORDTYPE);
            break;
        case TAG_TRANSACTTIME:
            add_timestamp(message, hf_nsmequities_orderentry_transacttime, &field);
            mark_field(message, seen, SEEN_TRANSACTTIME);
            break;
        case TAG_RULE80A:
            add_character(message, hf_nsmequities_orderentry_rule80a, &field);
            mark_field(message, seen, SEEN_RULE80A);
            break;
        case TAG_LIQUIDITYFLAG:
            add_liquidityflag_field(message, &field);
            mark_field(message, seen, SEEN_LIQUIDITYFLAG);
            break;
        case TAG_MAXFLOOR:
            add_decimal(message, hf_nsmequities_orderentry_maxfloor, &field);
            mark_field(message, seen, SEEN_MAXFLOOR);
            break;
        case TAG_CUSTOMERTYPE:
            add_customertype_field(message, &field);
            mark_field(message, seen, SEEN_CUSTOMERTYPE);
            break;
        case TAG_INTRADAYINDICATIVEPRICE:
            add_decimal(message, hf_nsmequities_orderentry_intradayindicativeprice, &field);
            mark_field(message, seen, SEEN_INTRADAYINDICATIVEPRICE);
            break;
        case TAG_CONTRABROKER:
            add_contrabroker_field(message, &field);
            mark_field(message, seen, SEEN_CONTRABROKER);
            break;
        case TAG_NOCONTRABROKERS:
            add_signed(message, hf_nsmequities_orderentry_nocontrabrokers, &field);
            mark_field(message, seen, SEEN_NOCONTRABROKERS);
            break;
        case TAG_EXTENDEDREASONCODE:
            add_text(message, hf_nsmequities_orderentry_extendedreasoncode, &field);
            mark_field(message, seen, SEEN_EXTENDEDREASONCODE);
            break;
        case TAG_LASTSHARES:
            add_decimal(message, hf_nsmequities_orderentry_lastshares, &field);
            mark_field(message, seen, SEEN_LASTSHARES);
            break;
        case TAG_LASTPX:
            add_decimal(message, hf_nsmequities_orderentry_lastpx, &field);
            mark_field(message, seen, SEEN_LASTPX);
            break;
        case TAG_LASTLIQUIDITYIND:
            add_signed(message, hf_nsmequities_orderentry_lastliquidityind, &field);
            mark_field(message, seen, SEEN_LASTLIQUIDITYIND);
            break;
        case TAG_ORIGCLORDID:
            add_text(message, hf_nsmequities_orderentry_origclordid, &field);
            mark_field(message, seen, SEEN_ORIGCLORDID);
            break;
        case TAG_TEXT:
            add_text(message, hf_nsmequities_orderentry_text, &field);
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
        default:
            add_undefined(message, &field);
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_ORDERID) |
        SEEN_BIT(SEEN_EXECID) |
        SEEN_BIT(SEEN_EXECTRANSTYPE) |
        SEEN_BIT(SEEN_EXECBROKER) |
        SEEN_BIT(SEEN_EXECTYPE) |
        SEEN_BIT(SEEN_ORDSTATUS) |
        SEEN_BIT(SEEN_SYMBOL) |
        SEEN_BIT(SEEN_SIDE) |
        SEEN_BIT(SEEN_ORDERQTY) |
        SEEN_BIT(SEEN_LEAVESQTY) |
        SEEN_BIT(SEEN_CUMQTY) |
        SEEN_BIT(SEEN_AVGPX);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_ORDERID)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_orderid);
        }
        if (!is_seen(seen, SEEN_EXECID)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_execid);
        }
        if (!is_seen(seen, SEEN_EXECTRANSTYPE)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_exectranstype);
        }
        if (!is_seen(seen, SEEN_EXECBROKER)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_execbroker);
        }
        if (!is_seen(seen, SEEN_EXECTYPE)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_exectype);
        }
        if (!is_seen(seen, SEEN_ORDSTATUS)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_ordstatus);
        }
        if (!is_seen(seen, SEEN_SYMBOL)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_symbol);
        }
        if (!is_seen(seen, SEEN_SIDE)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_side);
        }
        if (!is_seen(seen, SEEN_ORDERQTY)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_orderqty);
        }
        if (!is_seen(seen, SEEN_LEAVESQTY)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_leavesqty);
        }
        if (!is_seen(seen, SEEN_CUMQTY)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_cumqty);
        }
        if (!is_seen(seen, SEEN_AVGPX)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_avgpx);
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
            add_text(message, hf_nsmequities_orderentry_testreqid, &field);
            mark_field(message, seen, SEEN_TESTREQID);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }
}

/* Logon (A), sent by the Exchange */
static void
dissect_exchange_logon(fix_message *message, int offset)
{
    enum {
        SEEN_ENCRYPTMETHOD,
        SEEN_HEARTBTINT,
        SEEN_RESETSEQNUMFLAG,
        SEEN_RAWDATALENGTH,
        SEEN_RAWDATA
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_exchange_header(message, offset, "Logon");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_ENCRYPTMETHOD:
            add_signed(message, hf_nsmequities_orderentry_encryptmethod, &field);
            mark_field(message, seen, SEEN_ENCRYPTMETHOD);
            break;
        case TAG_HEARTBTINT:
            add_signed(message, hf_nsmequities_orderentry_heartbtint, &field);
            mark_field(message, seen, SEEN_HEARTBTINT);
            break;
        case TAG_RESETSEQNUMFLAG:
            add_boolean(message, hf_nsmequities_orderentry_resetseqnumflag, &field);
            message->reset = message->number != 0;
            mark_field(message, seen, SEEN_RESETSEQNUMFLAG);
            break;
        case TAG_RAWDATALENGTH:
            add_unsigned(message, hf_nsmequities_orderentry_rawdatalength, &field);
            mark_field(message, seen, SEEN_RAWDATALENGTH);
            offset = add_counted(message, hf_nsmequities_orderentry_rawdata, TAG_RAWDATA, offset);
            break;
        case TAG_RAWDATA:
            add_data(message, hf_nsmequities_orderentry_rawdata, &field);
            mark_field(message, seen, SEEN_RAWDATA);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_ENCRYPTMETHOD) |
        SEEN_BIT(SEEN_HEARTBTINT);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_ENCRYPTMETHOD)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_encryptmethod);
        }
        if (!is_seen(seen, SEEN_HEARTBTINT)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_heartbtint);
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
            add_text(message, hf_nsmequities_orderentry_text, &field);
            mark_field(message, seen, SEEN_TEXT);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }
}

/* OrderCancelReject (9), sent by the Exchange */
static void
dissect_exchange_ordercancelreject(fix_message *message, int offset)
{
    enum {
        SEEN_ORDERID,
        SEEN_CLORDID,
        SEEN_ORIGCLORDID,
        SEEN_ORDSTATUS,
        SEEN_CLIENTID,
        SEEN_CXLREJREASON,
        SEEN_CXLREJRESPONSETO,
        SEEN_TEXT
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_exchange_header(message, offset, "OrderCancelReject");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_ORDERID:
            add_text(message, hf_nsmequities_orderentry_orderid, &field);
            mark_field(message, seen, SEEN_ORDERID);
            break;
        case TAG_CLORDID:
            add_text(message, hf_nsmequities_orderentry_clordid, &field);
            mark_field(message, seen, SEEN_CLORDID);
            break;
        case TAG_ORIGCLORDID:
            add_text(message, hf_nsmequities_orderentry_origclordid, &field);
            mark_field(message, seen, SEEN_ORIGCLORDID);
            break;
        case TAG_ORDSTATUS:
            add_ordstatus_field(message, &field);
            mark_field(message, seen, SEEN_ORDSTATUS);
            break;
        case TAG_CLIENTID:
            add_text(message, hf_nsmequities_orderentry_clientid, &field);
            mark_field(message, seen, SEEN_CLIENTID);
            break;
        case TAG_CXLREJREASON:
            add_cxlrejreason_field(message, &field);
            mark_field(message, seen, SEEN_CXLREJREASON);
            break;
        case TAG_CXLREJRESPONSETO:
            add_cxlrejresponseto_field(message, &field);
            mark_field(message, seen, SEEN_CXLREJRESPONSETO);
            break;
        case TAG_TEXT:
            add_text(message, hf_nsmequities_orderentry_text, &field);
            mark_field(message, seen, SEEN_TEXT);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_ORDERID) |
        SEEN_BIT(SEEN_CLORDID) |
        SEEN_BIT(SEEN_ORIGCLORDID) |
        SEEN_BIT(SEEN_ORDSTATUS);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_ORDERID)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_orderid);
        }
        if (!is_seen(seen, SEEN_CLORDID)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_clordid);
        }
        if (!is_seen(seen, SEEN_ORIGCLORDID)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_origclordid);
        }
        if (!is_seen(seen, SEEN_ORDSTATUS)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_ordstatus);
        }
    }
}

/* OrderPurgeResponse (PR), sent by the Exchange */
static void
dissect_exchange_orderpurgeresponse(fix_message *message, int offset)
{
    enum {
        SEEN_ACCOUNT,
        SEEN_PURGEREQUESTTYPE,
        SEEN_PURGEREQUESTRESPONSE,
        SEEN_REJECTREASON,
        SEEN_CLIENTID,
        SEEN_SYMBOL,
        SEEN_SIDE,
        SEEN_GROUPID,
        SEEN_CLORDID
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_exchange_header(message, offset, "OrderPurgeResponse");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_ACCOUNT:
            add_text(message, hf_nsmequities_orderentry_account, &field);
            mark_field(message, seen, SEEN_ACCOUNT);
            break;
        case TAG_PURGEREQUESTTYPE:
            add_purgerequesttype_field(message, &field);
            mark_field(message, seen, SEEN_PURGEREQUESTTYPE);
            break;
        case TAG_PURGEREQUESTRESPONSE:
            add_signed(message, hf_nsmequities_orderentry_purgerequestresponse, &field);
            mark_field(message, seen, SEEN_PURGEREQUESTRESPONSE);
            break;
        case TAG_REJECTREASON:
            add_text(message, hf_nsmequities_orderentry_rejectreason, &field);
            mark_field(message, seen, SEEN_REJECTREASON);
            break;
        case TAG_CLIENTID:
            add_text(message, hf_nsmequities_orderentry_clientid, &field);
            mark_field(message, seen, SEEN_CLIENTID);
            break;
        case TAG_SYMBOL:
            add_text(message, hf_nsmequities_orderentry_symbol, &field);
            mark_field(message, seen, SEEN_SYMBOL);
            break;
        case TAG_SIDE:
            add_side_field(message, &field);
            mark_field(message, seen, SEEN_SIDE);
            break;
        case TAG_GROUPID:
            add_signed(message, hf_nsmequities_orderentry_groupid, &field);
            mark_field(message, seen, SEEN_GROUPID);
            break;
        case TAG_CLORDID:
            add_text(message, hf_nsmequities_orderentry_clordid, &field);
            mark_field(message, seen, SEEN_CLORDID);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_ACCOUNT) |
        SEEN_BIT(SEEN_PURGEREQUESTTYPE) |
        SEEN_BIT(SEEN_PURGEREQUESTRESPONSE) |
        SEEN_BIT(SEEN_CLIENTID) |
        SEEN_BIT(SEEN_CLORDID);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_ACCOUNT)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_account);
        }
        if (!is_seen(seen, SEEN_PURGEREQUESTTYPE)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_purgerequesttype);
        }
        if (!is_seen(seen, SEEN_PURGEREQUESTRESPONSE)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_purgerequestresponse);
        }
        if (!is_seen(seen, SEEN_CLIENTID)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_clientid);
        }
        if (!is_seen(seen, SEEN_CLORDID)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_clordid);
        }
    }
}

/* Reject (3), sent by the Exchange */
static void
dissect_exchange_reject(fix_message *message, int offset)
{
    enum {
        SEEN_REFSEQNUM,
        SEEN_REFTAGID,
        SEEN_REFMSGTYPE,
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
            add_unsigned(message, hf_nsmequities_orderentry_refseqnum, &field);
            mark_field(message, seen, SEEN_REFSEQNUM);
            break;
        case TAG_REFTAGID:
            add_signed(message, hf_nsmequities_orderentry_reftagid, &field);
            mark_field(message, seen, SEEN_REFTAGID);
            break;
        case TAG_REFMSGTYPE:
            add_text(message, hf_nsmequities_orderentry_refmsgtype, &field);
            mark_field(message, seen, SEEN_REFMSGTYPE);
            break;
        case TAG_SESSIONREJECTREASON:
            add_signed(message, hf_nsmequities_orderentry_sessionrejectreason, &field);
            mark_field(message, seen, SEEN_SESSIONREJECTREASON);
            break;
        case TAG_TEXT:
            add_text(message, hf_nsmequities_orderentry_text, &field);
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
            add_missing(message, message->item, hf_nsmequities_orderentry_refseqnum);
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
            add_unsigned(message, hf_nsmequities_orderentry_beginseqno, &field);
            mark_field(message, seen, SEEN_BEGINSEQNO);
            break;
        case TAG_ENDSEQNO:
            add_unsigned(message, hf_nsmequities_orderentry_endseqno, &field);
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
            add_missing(message, message->item, hf_nsmequities_orderentry_beginseqno);
        }
        if (!is_seen(seen, SEEN_ENDSEQNO)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_endseqno);
        }
    }
}

/* SequenceReset (4), sent by the Exchange */
static void
dissect_exchange_sequencereset(fix_message *message, int offset)
{
    enum {
        SEEN_GAPFILLFLAG,
        SEEN_NEWSEQNO
    };
    uint64_t seen[1] = { 0 };
    fix_field field;

    offset = dissect_exchange_header(message, offset, "SequenceReset");

    while (next_field(message, offset, &field)) {
        offset = field.next;

        switch (field.tag) {
        case TAG_GAPFILLFLAG:
            add_boolean(message, hf_nsmequities_orderentry_gapfillflag, &field);
            message->gap_fill = message->number != 0;
            mark_field(message, seen, SEEN_GAPFILLFLAG);
            break;
        case TAG_NEWSEQNO:
            add_unsigned(message, hf_nsmequities_orderentry_newseqno, &field);
            message->new_sequence = message->number;
            mark_field(message, seen, SEEN_NEWSEQNO);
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
            add_missing(message, message->item, hf_nsmequities_orderentry_newseqno);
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
            add_text(message, hf_nsmequities_orderentry_testreqid, &field);
            mark_field(message, seen, SEEN_TESTREQID);
            break;
        default:
            add_undefined(message, &field);
            break;
        }
    }

    const uint64_t required =
        SEEN_BIT(SEEN_TESTREQID);

    if (message->whole && (seen[0] & required) != required) {
        if (!is_seen(seen, SEEN_TESTREQID)) {
            add_missing(message, message->item, hf_nsmequities_orderentry_testreqid);
        }
    }
}

/* A message the specification does not have, past its header */
static void
dissect_unknown(fix_message *message, int offset)
{
    fix_field field;

    expert_add_info(message->pinfo, message->item, &ei_nsmequities_orderentry_message_unknown);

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
    case MSGTYPE_HEARTBEAT:
    case MSGTYPE_LOGON:
    case MSGTYPE_LOGOUT:
    case MSGTYPE_REJECT:
    case MSGTYPE_RESENDREQUEST:
    case MSGTYPE_SEQUENCERESET:
    case MSGTYPE_TESTREQUEST:
        return SENT_BY_BOTH;
    case MSGTYPE_NEWORDERSINGLE:
    case MSGTYPE_ORDERCANCELREPLACEREQUEST:
    case MSGTYPE_ORDERCANCELREQUEST:
    case MSGTYPE_ORDERPURGEREQUEST:
        return SENT_BY_CLIENT;
    case MSGTYPE_EXECUTIONREPORT:
    case MSGTYPE_ORDERCANCELREJECT:
    case MSGTYPE_ORDERPURGERESPONSE:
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
        case MSGTYPE_HEARTBEAT: dissect_client_heartbeat(message, offset); return;
        case MSGTYPE_LOGON: dissect_client_logon(message, offset); return;
        case MSGTYPE_LOGOUT: dissect_client_logout(message, offset); return;
        case MSGTYPE_NEWORDERSINGLE: dissect_client_newordersingle(message, offset); return;
        case MSGTYPE_ORDERCANCELREPLACEREQUEST: dissect_client_ordercancelreplacerequest(message, offset); return;
        case MSGTYPE_ORDERCANCELREQUEST: dissect_client_ordercancelrequest(message, offset); return;
        case MSGTYPE_ORDERPURGEREQUEST: dissect_client_orderpurgerequest(message, offset); return;
        case MSGTYPE_REJECT: dissect_client_reject(message, offset); return;
        case MSGTYPE_RESENDREQUEST: dissect_client_resendrequest(message, offset); return;
        case MSGTYPE_SEQUENCERESET: dissect_client_sequencereset(message, offset); return;
        case MSGTYPE_TESTREQUEST: dissect_client_testrequest(message, offset); return;
        default: dissect_unknown(message, dissect_client_header(message, offset, "Unknown")); return;
        }
    } else {
        switch (type) {
        case MSGTYPE_EXECUTIONREPORT: dissect_exchange_executionreport(message, offset); return;
        case MSGTYPE_HEARTBEAT: dissect_exchange_heartbeat(message, offset); return;
        case MSGTYPE_LOGON: dissect_exchange_logon(message, offset); return;
        case MSGTYPE_LOGOUT: dissect_exchange_logout(message, offset); return;
        case MSGTYPE_ORDERCANCELREJECT: dissect_exchange_ordercancelreject(message, offset); return;
        case MSGTYPE_ORDERPURGERESPONSE: dissect_exchange_orderpurgeresponse(message, offset); return;
        case MSGTYPE_REJECT: dissect_exchange_reject(message, offset); return;
        case MSGTYPE_RESENDREQUEST: dissect_exchange_resendrequest(message, offset); return;
        case MSGTYPE_SEQUENCERESET: dissect_exchange_sequencereset(message, offset); return;
        case MSGTYPE_TESTREQUEST: dissect_exchange_testrequest(message, offset); return;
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
    fix_session *session = (fix_session *)conversation_get_proto_data(conversation, proto_nsmequities_orderentry);

    if (session == NULL) {
        const struct tcp_analysis *tcp = get_tcp_conversation_data_idempotent(conversation);

        session = wmem_new0(wmem_file_scope(), fix_session);
        session->first_port = pinfo->srcport;

        /* The side connected to, else the side that did not speak first, or did where the sides are swapped */
        session->proven = tcp != NULL && tcp->server_port != 0;
        session->acceptor_port = pinfo->destport;

        if (nsmequities_orderentry_swap_sides) {
            session->acceptor_port = pinfo->srcport;
        }

        if (session->proven) {
            session->acceptor_port = tcp->server_port;
        }

        conversation_add_proto_data(conversation, proto_nsmequities_orderentry, session);
    }

    return session;
}

/* Side at a frame's source port: by the preferences, else by its session */
static fix_sender
sender_at(const packet_info *pinfo, const fix_session *session)
{
    if (nsmequities_orderentry_assume_role == ROLE_INITIATOR) {
        return SENT_BY_CLIENT;
    }

    if (nsmequities_orderentry_assume_role == ROLE_ACCEPTOR) {
        return SENT_BY_EXCHANGE;
    }

    if (nsmequities_orderentry_acceptor_port != 0 && pinfo->destport == nsmequities_orderentry_acceptor_port) {
        return SENT_BY_CLIENT;
    }

    if (nsmequities_orderentry_acceptor_port != 0 && pinfo->srcport == nsmequities_orderentry_acceptor_port) {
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

    expert_add_info_format(message->pinfo, message->item, &ei_nsmequities_orderentry_message_side, "Message is one only the %s sends", only);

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
            p_add_proto_data(wmem_file_scope(), message->pinfo, proto_nsmequities_orderentry, key,
                wmem_memdup(wmem_file_scope(), &taken, sizeof(taken)));
        }
    }

    found = (const fix_sequence *)p_get_proto_data(wmem_file_scope(), message->pinfo, proto_nsmequities_orderentry, key);

    if (found == NULL) {
        return;
    }

    if (found->expected != 0) {
        expected = proto_tree_add_uint64(message->tree, hf_nsmequities_orderentry_expected_sequence, message->tvb, 0, 0, found->expected);
        proto_item_set_generated(expected);
    }

    switch (found->state) {
    case SEQUENCE_GAP:
        expert_add_info_format(message->pinfo, number, &ei_nsmequities_orderentry_sequence_gap,
            "Sequence number %" PRIu64 " is higher than expected %" PRIu64 ", %" PRIu64 " missing",
            message->sequence, found->expected, message->sequence - found->expected);
        break;
    case SEQUENCE_LOW:
        expert_add_info_format(message->pinfo, number, &ei_nsmequities_orderentry_sequence_low,
            "Sequence number %" PRIu64 " is lower than expected %" PRIu64, message->sequence, found->expected);
        break;
    case SEQUENCE_DUPLICATE:
        expert_add_info(message->pinfo, number, &ei_nsmequities_orderentry_sequence_duplicate);
        break;
    case SEQUENCE_RESET:
        expert_add_info_format(message->pinfo, number, &ei_nsmequities_orderentry_sequence_reset,
            "Sequence number is reset to %" PRIu64, message->new_sequence);
        break;
    case SEQUENCE_LOWERED:
        expert_add_info_format(message->pinfo, number, &ei_nsmequities_orderentry_sequence_lowered,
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

    if (!add_unsigned(message, hf_nsmequities_orderentry_checksum, field)) {
        return;
    }

    if (field->length != 3 || message->number != sum) {
        expert_add_info_format(message->pinfo, message->field, &ei_nsmequities_orderentry_checksum, "Bad checksum, it should be %03u", sum);
        verdict = PROTO_CHECKSUM_E_BAD;
    }

    status = proto_tree_add_uint(message->tree, hf_nsmequities_orderentry_checksum_status, message->tvb, field->value, field->length, verdict);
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
    message.item = proto_tree_add_item(tree, proto_nsmequities_orderentry, tvb, start, frame->size, ENC_NA);
    message.tree = proto_item_add_subtree(message.item, ett_nsmequities_orderentry);

    if (read_field(&message, offset, &field)) {
        add_text(&message, hf_nsmequities_orderentry_beginstring, &field);
        offset = field.next;
    }

    if (read_field(&message, offset, &field) && field.tag == TAG_BODYLENGTH) {
        add_unsigned(&message, hf_nsmequities_orderentry_bodylength, &field);
        offset = field.next;

        if (frame->complete && !frame->framed) {
            expert_add_info_format(pinfo, message.field, &ei_nsmequities_orderentry_body_length, "BodyLength is %" PRIu64 ", the body is %d bytes",
                message.number, message.end - offset);
        }
    } else if (frame->complete) {
        expert_add_info_format(pinfo, message.item, &ei_nsmequities_orderentry_field_order, "BodyLength is not the second field");
    }

    if (read_field(&message, offset, &field) && field.tag == TAG_MSGTYPE) {
        type = pack_value(&message, &field);
    } else if (frame->complete) {
        expert_add_info_format(pinfo, message.item, &ei_nsmequities_orderentry_field_order, "MsgType is not the third field");
    }

    dissect_message(&message, resolve_sender(&message, session, type), type, offset);

    check_sequence(&message, session, key);

    /* The checksum lies past where the message's fields end */
    offset = message.end;
    message.end = start + frame->size;

    if (read_field(&message, offset, &field)) {
        dissect_checksum(&message, start, &field);
    } else if (frame->complete) {
        add_missing(&message, message.item, hf_nsmequities_orderentry_checksum);
    }
}

static int
dissect_nsmequities_orderentry(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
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

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "NSMEQUITIES.ORDERENTRY.FIX");
    col_clear(pinfo->cinfo, COL_INFO);

    while (offset < length) {
        fix_frame frame;

        /* Bytes from a message whose start was not seen */
        if (!starts_frame(bytes + offset, length - offset)) {
            const int next = find_frame(bytes, offset, length);

            proto_tree_add_item(tree, hf_nsmequities_orderentry_continuation, tvb, offset, next - offset, ENC_NA);
            col_append_sep_str(pinfo->cinfo, COL_INFO, NULL, "Continuation");
            offset = next;
            continue;
        }

        measure_frame(bytes + offset, length - offset, &frame);

        if (!frame.complete && nsmequities_orderentry_desegment && pinfo->can_desegment) {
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
dissect_nsmequities_orderentry_heur(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    if (tvb_captured_length(tvb) < (unsigned)FRAME_START_SIZE || tvb_memeql(tvb, 0, (const uint8_t *)FRAME_START, FRAME_START_SIZE) != 0) {
        return false;
    }

    conversation_set_dissector(find_or_create_conversation(pinfo), nsmequities_orderentry_handle);
    dissect_nsmequities_orderentry(tvb, pinfo, tree, data);

    return true;
}

void
proto_register_nsmequities_orderentry(void)
{
    static hf_register_info hf[] = {
        { &hf_nsmequities_orderentry_account,
          { "Account (1)", "nsmequities.orderentry.account",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_avgpx,
          { "AvgPx (6)", "nsmequities.orderentry.avgpx",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_beginseqno,
          { "BeginSeqNo (7)", "nsmequities.orderentry.beginseqno",
            FT_UINT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_beginstring,
          { "BeginString (8)", "nsmequities.orderentry.beginstring",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_bodylength,
          { "BodyLength (9)", "nsmequities.orderentry.bodylength",
            FT_UINT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_checksum,
          { "CheckSum (10)", "nsmequities.orderentry.checksum",
            FT_UINT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_clordid,
          { "ClOrdID (11)", "nsmequities.orderentry.clordid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_cumqty,
          { "CumQty (14)", "nsmequities.orderentry.cumqty",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_endseqno,
          { "EndSeqNo (16)", "nsmequities.orderentry.endseqno",
            FT_UINT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_execid,
          { "ExecID (17)", "nsmequities.orderentry.execid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_execinst,
          { "ExecInst (18)", "nsmequities.orderentry.execinst",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_execrefid,
          { "ExecRefID (19)", "nsmequities.orderentry.execrefid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_exectranstype,
          { "ExecTransType (20)", "nsmequities.orderentry.exectranstype",
            FT_CHAR, BASE_HEX, VALS(nsmequities_orderentry_exectranstype_vals), 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_handlinst,
          { "HandlInst (21)", "nsmequities.orderentry.handlinst",
            FT_CHAR, BASE_HEX, VALS(nsmequities_orderentry_handlinst_vals), 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_lastpx,
          { "LastPx (31)", "nsmequities.orderentry.lastpx",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_lastshares,
          { "LastShares (32)", "nsmequities.orderentry.lastshares",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_msgseqnum,
          { "MsgSeqNum (34)", "nsmequities.orderentry.msgseqnum",
            FT_UINT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_msgtype,
          { "MsgType (35)", "nsmequities.orderentry.msgtype",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_newseqno,
          { "NewSeqNo (36)", "nsmequities.orderentry.newseqno",
            FT_UINT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_orderid,
          { "OrderID (37)", "nsmequities.orderentry.orderid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_orderqty,
          { "OrderQty (38)", "nsmequities.orderentry.orderqty",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_ordstatus,
          { "OrdStatus (39)", "nsmequities.orderentry.ordstatus",
            FT_CHAR, BASE_HEX, VALS(nsmequities_orderentry_ordstatus_vals), 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_ordtype,
          { "OrdType (40)", "nsmequities.orderentry.ordtype",
            FT_CHAR, BASE_HEX, VALS(nsmequities_orderentry_ordtype_vals), 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_origclordid,
          { "OrigClOrdID (41)", "nsmequities.orderentry.origclordid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_possdupflag,
          { "PossDupFlag (43)", "nsmequities.orderentry.possdupflag",
            FT_BOOLEAN, BASE_NONE, TFS(&nsmequities_orderentry_flag_tfs), 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_price,
          { "Price (44)", "nsmequities.orderentry.price",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_refseqnum,
          { "RefSeqNum (45)", "nsmequities.orderentry.refseqnum",
            FT_UINT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_rule80a,
          { "Rule80A (47)", "nsmequities.orderentry.rule80a",
            FT_CHAR, BASE_HEX, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_sendercompid,
          { "SenderCompID (49)", "nsmequities.orderentry.sendercompid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_sendersubid,
          { "SenderSubID (50)", "nsmequities.orderentry.sendersubid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_sendingtime,
          { "SendingTime (52)", "nsmequities.orderentry.sendingtime",
            FT_ABSOLUTE_TIME, ABSOLUTE_TIME_UTC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_side,
          { "Side (54)", "nsmequities.orderentry.side",
            FT_CHAR, BASE_HEX, VALS(nsmequities_orderentry_side_vals), 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_symbol,
          { "Symbol (55)", "nsmequities.orderentry.symbol",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_targetcompid,
          { "TargetCompID (56)", "nsmequities.orderentry.targetcompid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_targetsubid,
          { "TargetSubID (57)", "nsmequities.orderentry.targetsubid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_text,
          { "Text (58)", "nsmequities.orderentry.text",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_timeinforce,
          { "TimeInForce (59)", "nsmequities.orderentry.timeinforce",
            FT_CHAR, BASE_HEX, VALS(nsmequities_orderentry_timeinforce_vals), 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_transacttime,
          { "TransactTime (60)", "nsmequities.orderentry.transacttime",
            FT_ABSOLUTE_TIME, ABSOLUTE_TIME_UTC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_settlmnttyp,
          { "SettlmntTyp (63)", "nsmequities.orderentry.settlmnttyp",
            FT_CHAR, BASE_HEX, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_futsettdate,
          { "FutSettDate (64)", "nsmequities.orderentry.futsettdate",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_tradedate,
          { "TradeDate (75)", "nsmequities.orderentry.tradedate",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_execbroker,
          { "ExecBroker (76)", "nsmequities.orderentry.execbroker",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_rawdatalength,
          { "RawDataLength (95)", "nsmequities.orderentry.rawdatalength",
            FT_UINT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_rawdata,
          { "RawData (96)", "nsmequities.orderentry.rawdata",
            FT_BYTES, BASE_SHOW_ASCII_PRINTABLE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_possresend,
          { "PossResend (97)", "nsmequities.orderentry.possresend",
            FT_BOOLEAN, BASE_NONE, TFS(&nsmequities_orderentry_flag_tfs), 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_encryptmethod,
          { "EncryptMethod (98)", "nsmequities.orderentry.encryptmethod",
            FT_INT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_cxlrejreason,
          { "CxlRejReason (102)", "nsmequities.orderentry.cxlrejreason",
            FT_INT64, BASE_DEC|BASE_VAL64_STRING, VALS64(nsmequities_orderentry_cxlrejreason_vals), 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_ordrejreason,
          { "OrdRejReason (103)", "nsmequities.orderentry.ordrejreason",
            FT_INT64, BASE_DEC|BASE_VAL64_STRING, VALS64(nsmequities_orderentry_ordrejreason_vals), 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_heartbtint,
          { "HeartBtInt (108)", "nsmequities.orderentry.heartbtint",
            FT_INT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_clientid,
          { "ClientID (109)", "nsmequities.orderentry.clientid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_minqty,
          { "MinQty (110)", "nsmequities.orderentry.minqty",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_maxfloor,
          { "MaxFloor (111)", "nsmequities.orderentry.maxfloor",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_testreqid,
          { "TestReqID (112)", "nsmequities.orderentry.testreqid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_locatereqd,
          { "LocateReqd (114)", "nsmequities.orderentry.locatereqd",
            FT_BOOLEAN, BASE_NONE, TFS(&nsmequities_orderentry_locatereqd_tfs), 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_origsendingtime,
          { "OrigSendingTime (122)", "nsmequities.orderentry.origsendingtime",
            FT_ABSOLUTE_TIME, ABSOLUTE_TIME_UTC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_gapfillflag,
          { "GapFillFlag (123)", "nsmequities.orderentry.gapfillflag",
            FT_BOOLEAN, BASE_NONE, TFS(&nsmequities_orderentry_flag_tfs), 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_expiretime,
          { "ExpireTime (126)", "nsmequities.orderentry.expiretime",
            FT_ABSOLUTE_TIME, ABSOLUTE_TIME_UTC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_resetseqnumflag,
          { "ResetSeqNumFlag (141)", "nsmequities.orderentry.resetseqnumflag",
            FT_BOOLEAN, BASE_NONE, TFS(&nsmequities_orderentry_flag_tfs), 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_exectype,
          { "ExecType (150)", "nsmequities.orderentry.exectype",
            FT_CHAR, BASE_HEX, VALS(nsmequities_orderentry_exectype_vals), 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_leavesqty,
          { "LeavesQty (151)", "nsmequities.orderentry.leavesqty",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_pegdifference,
          { "PegDifference (211)", "nsmequities.orderentry.pegdifference",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_reftagid,
          { "RefTagID (371)", "nsmequities.orderentry.reftagid",
            FT_INT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_refmsgtype,
          { "RefMsgType (372)", "nsmequities.orderentry.refmsgtype",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_sessionrejectreason,
          { "SessionRejectReason (373)", "nsmequities.orderentry.sessionrejectreason",
            FT_INT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_contrabroker,
          { "ContraBroker (375)", "nsmequities.orderentry.contrabroker",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_execrestatementreason,
          { "ExecRestatementReason (378)", "nsmequities.orderentry.execrestatementreason",
            FT_INT64, BASE_DEC|BASE_VAL64_STRING, VALS64(nsmequities_orderentry_execrestatementreason_vals), 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_nocontrabrokers,
          { "NoContraBrokers (382)", "nsmequities.orderentry.nocontrabrokers",
            FT_INT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_cxlrejresponseto,
          { "CxlRejResponseTo (434)", "nsmequities.orderentry.cxlrejresponseto",
            FT_INT64, BASE_DEC|BASE_VAL64_STRING, VALS64(nsmequities_orderentry_cxlrejresponseto_vals), 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_rejectreason,
          { "RejectReason (532)", "nsmequities.orderentry.rejectreason",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_lastliquidityind,
          { "LastLiquidityInd (851)", "nsmequities.orderentry.lastliquidityind",
            FT_INT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_aiqstrategy,
          { "AIQStrategy (7928)", "nsmequities.orderentry.aiqstrategy",
            FT_CHAR, BASE_HEX, VALS(nsmequities_orderentry_aiqstrategy_vals), 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_displayrange,
          { "DisplayRange (8020)", "nsmequities.orderentry.displayrange",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_displayinst,
          { "DisplayInst (9140)", "nsmequities.orderentry.displayinst",
            FT_CHAR, BASE_HEX, VALS(nsmequities_orderentry_displayinst_vals), 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_crosstradeflag,
          { "CrossTradeFlag (9355)", "nsmequities.orderentry.crosstradeflag",
            FT_CHAR, BASE_HEX, VALS(nsmequities_orderentry_crosstradeflag_vals), 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_displayexecinst,
          { "DisplayExecInst (9391)", "nsmequities.orderentry.displayexecinst",
            FT_CHAR, BASE_HEX, VALS(nsmequities_orderentry_displayexecinst_vals), 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_displayprice,
          { "DisplayPrice (9392)", "nsmequities.orderentry.displayprice",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_marketabilityinstructions,
          { "MarketabilityInstructions (9395)", "nsmequities.orderentry.marketabilityinstructions",
            FT_INT64, BASE_DEC|BASE_VAL64_STRING, VALS64(nsmequities_orderentry_marketabilityinstructions_vals), 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_displaypegdifference,
          { "DisplayPegDifference (9396)", "nsmequities.orderentry.displaypegdifference",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_liquidityflag,
          { "LiquidityFlag (9882)", "nsmequities.orderentry.liquidityflag",
            FT_CHAR, BASE_HEX, VALS(nsmequities_orderentry_liquidityflag_vals), 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_customertype,
          { "CustomerType (20006)", "nsmequities.orderentry.customertype",
            FT_CHAR, BASE_HEX, VALS(nsmequities_orderentry_customertype_vals), 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_intradayindicativeprice,
          { "IntradayIndicativePrice (20007)", "nsmequities.orderentry.intradayindicativeprice",
            FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_groupid,
          { "GroupId (20107)", "nsmequities.orderentry.groupid",
            FT_INT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_locatebroker,
          { "LocateBroker (21002)", "nsmequities.orderentry.locatebroker",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_purgerequesttype,
          { "PurgeRequestType (22202)", "nsmequities.orderentry.purgerequesttype",
            FT_INT64, BASE_DEC|BASE_VAL64_STRING, VALS64(nsmequities_orderentry_purgerequesttype_vals), 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_purgerequestresponse,
          { "PurgeRequestResponse (22203)", "nsmequities.orderentry.purgerequestresponse",
            FT_INT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_extendedreasoncode,
          { "ExtendedReasonCode (22204)", "nsmequities.orderentry.extendedreasoncode",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_aiqgroupid,
          { "AIQGroupID (22205)", "nsmequities.orderentry.aiqgroupid",
            FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_checksum_status,
          { "Checksum Status", "nsmequities.orderentry.checksum.status",
            FT_UINT8, BASE_NONE, VALS(proto_checksum_vals), 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_expected_sequence,
          { "Expected Sequence Number", "nsmequities.orderentry.sequence.expected",
            FT_UINT64, BASE_DEC, NULL, 0x0, NULL, HFILL }
        },
        { &hf_nsmequities_orderentry_invalid_value,
          { "Invalid Value", "nsmequities.orderentry.invalid",
            FT_STRING, BASE_NONE, NULL, 0x0, "Value that is not of its field's type", HFILL }
        },
        { &hf_nsmequities_orderentry_undefined_field,
          { "Undefined Field", "nsmequities.orderentry.undefined",
            FT_STRING, BASE_NONE, NULL, 0x0, "Field its message does not have", HFILL }
        },
        { &hf_nsmequities_orderentry_malformed_field,
          { "Malformed Field", "nsmequities.orderentry.malformed",
            FT_BYTES, BASE_SHOW_ASCII_PRINTABLE, NULL, 0x0, "Bytes that are not tag=value", HFILL }
        },
        { &hf_nsmequities_orderentry_continuation,
          { "Continuation Data", "nsmequities.orderentry.continuation",
            FT_BYTES, BASE_SHOW_ASCII_PRINTABLE, NULL, 0x0, "Bytes of a message whose start was not seen", HFILL }
        },
    };

    static int *ett[] = {
        &ett_nsmequities_orderentry,
        &ett_nsmequities_orderentry_group,
        &ett_nsmequities_orderentry_entry,
    };

    static ei_register_info ei[] = {
        { &ei_nsmequities_orderentry_field_malformed,
          { "nsmequities.orderentry.field.malformed", PI_MALFORMED, PI_ERROR,
            "Field is not tag=value", EXPFILL }
        },
        { &ei_nsmequities_orderentry_field_required,
          { "nsmequities.orderentry.field.required", PI_PROTOCOL, PI_WARN,
            "Required field is missing", EXPFILL }
        },
        { &ei_nsmequities_orderentry_field_repeated,
          { "nsmequities.orderentry.field.repeated", PI_PROTOCOL, PI_WARN,
            "Field appears more than once", EXPFILL }
        },
        { &ei_nsmequities_orderentry_field_undefined,
          { "nsmequities.orderentry.field.undefined", PI_PROTOCOL, PI_WARN,
            "Field is not defined for this message", EXPFILL }
        },
        { &ei_nsmequities_orderentry_field_order,
          { "nsmequities.orderentry.field.order", PI_PROTOCOL, PI_WARN,
            "Field is out of order", EXPFILL }
        },
        { &ei_nsmequities_orderentry_value_empty,
          { "nsmequities.orderentry.value.empty", PI_PROTOCOL, PI_WARN,
            "Field has no value", EXPFILL }
        },
        { &ei_nsmequities_orderentry_value_invalid,
          { "nsmequities.orderentry.value.invalid", PI_PROTOCOL, PI_WARN,
            "Value is not of the field's type", EXPFILL }
        },
        { &ei_nsmequities_orderentry_value_unlisted,
          { "nsmequities.orderentry.value.unlisted", PI_PROTOCOL, PI_NOTE,
            "Value is not listed in the specification", EXPFILL }
        },
        { &ei_nsmequities_orderentry_value_long,
          { "nsmequities.orderentry.value.long", PI_PROTOCOL, PI_WARN,
            "Value is longer than the specification allows", EXPFILL }
        },
        { &ei_nsmequities_orderentry_group_count,
          { "nsmequities.orderentry.group.count", PI_PROTOCOL, PI_WARN,
            "Group count does not match its entries", EXPFILL }
        },
        { &ei_nsmequities_orderentry_data_length,
          { "nsmequities.orderentry.data.length", PI_PROTOCOL, PI_WARN,
            "Data is not the length its length field states", EXPFILL }
        },
        { &ei_nsmequities_orderentry_body_length,
          { "nsmequities.orderentry.bodylength.bad", PI_PROTOCOL, PI_ERROR,
            "BodyLength does not match the body", EXPFILL }
        },
        { &ei_nsmequities_orderentry_checksum,
          { "nsmequities.orderentry.checksum.bad", PI_CHECKSUM, PI_ERROR,
            "Bad checksum", EXPFILL }
        },
        { &ei_nsmequities_orderentry_message_unknown,
          { "nsmequities.orderentry.message.unknown", PI_UNDECODED, PI_WARN,
            "MsgType is not in the specification", EXPFILL }
        },
        { &ei_nsmequities_orderentry_message_side,
          { "nsmequities.orderentry.message.side", PI_PROTOCOL, PI_WARN,
            "Message is not one this side sends", EXPFILL }
        },
        { &ei_nsmequities_orderentry_sequence_gap,
          { "nsmequities.orderentry.sequence.gap", PI_SEQUENCE, PI_WARN,
            "Sequence number is higher than expected", EXPFILL }
        },
        { &ei_nsmequities_orderentry_sequence_low,
          { "nsmequities.orderentry.sequence.low", PI_SEQUENCE, PI_ERROR,
            "Sequence number is lower than expected", EXPFILL }
        },
        { &ei_nsmequities_orderentry_sequence_duplicate,
          { "nsmequities.orderentry.sequence.duplicate", PI_SEQUENCE, PI_NOTE,
            "Possible duplicate of an earlier message", EXPFILL }
        },
        { &ei_nsmequities_orderentry_sequence_reset,
          { "nsmequities.orderentry.sequence.reset", PI_SEQUENCE, PI_NOTE,
            "Sequence number is reset", EXPFILL }
        },
        { &ei_nsmequities_orderentry_sequence_lowered,
          { "nsmequities.orderentry.sequence.lowered", PI_SEQUENCE, PI_ERROR,
            "New sequence number is lower than expected", EXPFILL }
        },
    };

    expert_module_t *experts;
    module_t *preferences;

    proto_nsmequities_orderentry = proto_register_protocol("Nasdaq Order Entry Fix", "NSMEQUITIES.ORDERENTRY.FIX", "nsmequities.orderentry");

    proto_register_field_array(proto_nsmequities_orderentry, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    experts = expert_register_protocol(proto_nsmequities_orderentry);
    expert_register_field_array(experts, ei, array_length(ei));

    preferences = prefs_register_protocol(proto_nsmequities_orderentry, NULL);
    prefs_register_bool_preference(preferences, "desegment",
        "Reassemble messages spanning multiple TCP segments",
        "Whether messages spanning multiple TCP segments are reassembled."
        " To use this option, you must also enable \"Allow subdissectors to reassemble TCP streams\" in the TCP protocol settings.",
        &nsmequities_orderentry_desegment);
    prefs_register_enum_preference(preferences, "role.assume",
        "Assume role",
        "Connection role assumed for every frame, for captures that start mid conversation",
        &nsmequities_orderentry_assume_role, nsmequities_orderentry_assume_role_vals, false);
    prefs_register_uint_preference(preferences, "role.acceptorport",
        "Acceptor port",
        "Port the acceptor listens on, 0 resolves each frame's role from its conversation",
        10, &nsmequities_orderentry_acceptor_port);
    prefs_register_bool_preference(preferences, "role.swapsides",
        "Swap sides",
        "The first frame seen of each conversation was the acceptor's, not the initiator's, for captures that start mid conversation."
        " A connect, or a message only one side sends, tells the sides without it.",
        &nsmequities_orderentry_swap_sides);

    nsmequities_orderentry_handle = register_dissector("nsmequities_orderentry", dissect_nsmequities_orderentry, proto_nsmequities_orderentry);
}

void
proto_reg_handoff_nsmequities_orderentry(void)
{
    dissector_add_for_decode_as_with_preference("tcp.port", nsmequities_orderentry_handle);

    /* Every Fix venue starts its messages alike, so this is turned on only by choice */
    heur_dissector_add("tcp", dissect_nsmequities_orderentry_heur, "Nasdaq Order Entry Fix over TCP",
        "nsmequities_orderentry_tcp", proto_nsmequities_orderentry, HEURISTIC_DISABLE);
}
