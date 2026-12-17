// packet-iexequities-topssnap.c
/* packet-iexequities-topssnap.c
 * IEX TOPS SNAP Wireshark Dissector
 *
 * Protocol:
 *   Organization: Investors Exchange
 *   Version: 1.6
 *   Publication: Tuesday, June 2, 2026
 *   Specification: IEX TOPS SNAP Specification v1.6.pdf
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
#include <wsutil/array.h>
#include <wsutil/str_util.h>

void proto_register_iexequities_topssnap(void);
void proto_reg_handoff_iexequities_topssnap(void);

static dissector_handle_t iexequities_topssnap_handle;

static int proto_iexequities_topssnap;

/*
 * IexEquities Tops Header
 */

#define IEXEQUITIES_TOPSSNAP_HEADER_SIZE 3 /* Message */

/*
 * IexEquities Tops Field Handles
 */

static int hf_iexequities_topssnap_adjusted_poc_price;
static int hf_iexequities_topssnap_ask_price;
static int hf_iexequities_topssnap_ask_size;
static int hf_iexequities_topssnap_auction_book_clearing_price;
static int hf_iexequities_topssnap_auction_type;
static int hf_iexequities_topssnap_authentication_token;
static int hf_iexequities_topssnap_bid_price;
static int hf_iexequities_topssnap_bid_size;
static int hf_iexequities_topssnap_channel_id;
static int hf_iexequities_topssnap_collar_reference_price;
static int hf_iexequities_topssnap_detail;
static int hf_iexequities_topssnap_etp;
static int hf_iexequities_topssnap_extended_hours;
static int hf_iexequities_topssnap_extension_number;
static int hf_iexequities_topssnap_first_message_sequence_number;
static int hf_iexequities_topssnap_iex_tp_message_block_length;
static int hf_iexequities_topssnap_iex_tp_message_length;
static int hf_iexequities_topssnap_iex_tp_message_type;
static int hf_iexequities_topssnap_imbalance_shares;
static int hf_iexequities_topssnap_imbalance_side;
static int hf_iexequities_topssnap_indicative_clearing_price;
static int hf_iexequities_topssnap_intermarket_sweep;
static int hf_iexequities_topssnap_lower_auction_collar;
static int hf_iexequities_topssnap_luld_tier;
static int hf_iexequities_topssnap_market_session;
static int hf_iexequities_topssnap_message_count;
static int hf_iexequities_topssnap_message_length;
static int hf_iexequities_topssnap_message_protocol_id;
static int hf_iexequities_topssnap_message_type;
static int hf_iexequities_topssnap_minimum_sequence_number;
static int hf_iexequities_topssnap_odd_lot;
static int hf_iexequities_topssnap_official_price;
static int hf_iexequities_topssnap_operational_halt_status;
static int hf_iexequities_topssnap_paired_shares;
static int hf_iexequities_topssnap_payload_length;
static int hf_iexequities_topssnap_price;
static int hf_iexequities_topssnap_price_type;
static int hf_iexequities_topssnap_quote_update_flags;
static int hf_iexequities_topssnap_reason;
static int hf_iexequities_topssnap_reference_price;
static int hf_iexequities_topssnap_reject_reason_code;
static int hf_iexequities_topssnap_reserved;
static int hf_iexequities_topssnap_retail_liquidity_indicator;
static int hf_iexequities_topssnap_round_lot_size;
static int hf_iexequities_topssnap_sale_condition_flags;
static int hf_iexequities_topssnap_scheduled_auction_time;
static int hf_iexequities_topssnap_security_directory_flags;
static int hf_iexequities_topssnap_send_time;
static int hf_iexequities_topssnap_session_id;
static int hf_iexequities_topssnap_short_sale_price_test_status;
static int hf_iexequities_topssnap_single_price_cross_trade;
static int hf_iexequities_topssnap_size;
static int hf_iexequities_topssnap_snapshot_length;
static int hf_iexequities_topssnap_snapshot_sequence_number;
static int hf_iexequities_topssnap_stream_offset;
static int hf_iexequities_topssnap_symbol;
static int hf_iexequities_topssnap_symbol_availability;
static int hf_iexequities_topssnap_system_event;
static int hf_iexequities_topssnap_test_security;
static int hf_iexequities_topssnap_timestamp;
static int hf_iexequities_topssnap_trade_id;
static int hf_iexequities_topssnap_trade_through_exempt;
static int hf_iexequities_topssnap_trading_status;
static int hf_iexequities_topssnap_unused_3;
static int hf_iexequities_topssnap_unused_5;
static int hf_iexequities_topssnap_unused_6;
static int hf_iexequities_topssnap_upper_auction_collar;
static int hf_iexequities_topssnap_version;
static int hf_iexequities_topssnap_when_issued;

/*
 * IexEquities Tops Subtrees
 */

static int ett_iexequities_topssnap;
static int ett_iexequities_topssnap_header;
static int ett_iexequities_topssnap_message;
static int ett_iexequities_topssnap_security_directory_flags;
static int ett_iexequities_topssnap_quote_update_flags;
static int ett_iexequities_topssnap_sale_condition_flags;
static int ett_iexequities_topssnap_message_header;
static int ett_iexequities_topssnap_iextp_header;

/*
 * IexEquities Tops Expert Information
 */

static expert_field ei_iexequities_topssnap_length;

/*
 * IexEquities Tops Preferences
 */


#define IEXEQUITIES_TOPSSNAP_VERSION_AUTOMATIC 0
#define IEXEQUITIES_TOPSSNAP_VERSION_1_6     1

static const enum_val_t iexequities_topssnap_pref_version_vals[] = {
    { "automatic", "Automatic (by send time)", IEXEQUITIES_TOPSSNAP_VERSION_AUTOMATIC },
    { "v1.6", "1.6", IEXEQUITIES_TOPSSNAP_VERSION_1_6 },
    { NULL, NULL, 0 }
};

/* The version a frame was read with, for the protocol line */
static const char *
iexequities_topssnap_version_name(int version)
{
    switch (version) {
    case IEXEQUITIES_TOPSSNAP_VERSION_1_6:
        return "1.6";
    }

    return "";
}

static int iexequities_topssnap_pref_version = IEXEQUITIES_TOPSSNAP_VERSION_AUTOMATIC;

/* Version effective times, seconds since the unix epoch */

/* Show preferences, one per message and struct */
static bool iexequities_topssnap_show_headers = true;
static bool iexequities_topssnap_show_application_messages = true;

/* Show padding preference */

static bool iexequities_topssnap_show_padding = false;

/* Decimal places shown, the wire precision by default */

static unsigned iexequities_topssnap_pref_decimal_places = 4;

/* Ports the feed arrives on, assigned per deployment */
#define IEXEQUITIES_TOPSSNAP_PORTS_PREFERENCE_DEFAULT "11380,33380"
#define IEXEQUITIES_TOPSSNAP_PORTS_PREFERENCE_MAXIMUM 65535

static range_t *iexequities_topssnap_pref_ports;

/*
 * IexEquities Tops Methods
 */

/* Select the protocol version, this protocol has one */
static int
iexequities_topssnap_version(uint64_t seconds _U_)
{
    return IEXEQUITIES_TOPSSNAP_VERSION_1_6;
}

/* Round the fraction to the preferred decimal places, half away from zero */
static void
iexequities_topssnap_decimal_places(char *buf)
{
    char *point = strchr(buf, '.');

    if (point == NULL) {
        return;
    }

    unsigned places = iexequities_topssnap_pref_decimal_places;

    if (places >= strlen(point + 1)) {
        return;
    }

    /* The first digit dropped decides the rounding */
    bool up = point[1 + places] >= '5';
    char *end = point + 1 + places;

    if (places == 0) {
        end = point;
    }

    *end = '\0';

    if (!up) {
        return;
    }

    /* Carry from the last digit kept, over the point, the nines turning to zeros */
    char *digit = end - 1;

    while (digit >= buf && (*digit == '9' || *digit == '.')) {
        if (*digit == '9') {
            *digit = '0';
        }

        digit--;
    }

    if (digit >= buf && *digit >= '0' && *digit <= '8') {
        (*digit)++;
        return;
    }

    /* Every digit carried, so a one leads them, after the sign */
    char *lead = digit + 1;

    memmove(lead + 1, lead, strlen(lead) + 1);
    *lead = '1';
}

/* Format an implied 4 decimal place value */
static void
iexequities_topssnap_format_decimal_4_64(char *buf, uint64_t raw)
{
    int64_t value = (int64_t)raw;
    int64_t units = value / 10000;
    int64_t fraction = value % 10000;

    if (fraction < 0) {
        fraction = -fraction;
    }

    if (value < 0 && units == 0) {
        snprintf(buf, ITEM_LABEL_LENGTH, "-0.%04" PRId64, fraction);
    }
    else {
        snprintf(buf, ITEM_LABEL_LENGTH, "%" PRId64 ".%04" PRId64, units, fraction);
    }

    iexequities_topssnap_decimal_places(buf);
}

/*
 * IexEquities Tops Fields
 */

/* Adjusted Poc Price */
#define IEXEQUITIES_TOPSSNAP_ADJUSTED_POC_PRICE_SIZE 8

static unsigned
parse_iexequities_topssnap_adjusted_poc_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_adjusted_poc_price, tvb, offset, IEXEQUITIES_TOPSSNAP_ADJUSTED_POC_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_ADJUSTED_POC_PRICE_SIZE;
}

/* Ask Price */
#define IEXEQUITIES_TOPSSNAP_ASK_PRICE_SIZE 8

static unsigned
parse_iexequities_topssnap_ask_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_ask_price, tvb, offset, IEXEQUITIES_TOPSSNAP_ASK_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_ASK_PRICE_SIZE;
}

/* Ask Size */
#define IEXEQUITIES_TOPSSNAP_ASK_SIZE_SIZE 4

static unsigned
parse_iexequities_topssnap_ask_size(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_ask_size, tvb, offset, IEXEQUITIES_TOPSSNAP_ASK_SIZE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_ASK_SIZE_SIZE;
}

/* Auction Book Clearing Price */
#define IEXEQUITIES_TOPSSNAP_AUCTION_BOOK_CLEARING_PRICE_SIZE 8

static unsigned
parse_iexequities_topssnap_auction_book_clearing_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_auction_book_clearing_price, tvb, offset, IEXEQUITIES_TOPSSNAP_AUCTION_BOOK_CLEARING_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_AUCTION_BOOK_CLEARING_PRICE_SIZE;
}

/* Auction Type */
#define IEXEQUITIES_TOPSSNAP_AUCTION_TYPE_SIZE 1

static const value_string iexequities_topssnap_auction_type_vals[] = {
    { 'O', "Opening Auction" },
    { 'C', "Closing Auction" },
    { 'I', "Ipo Auction" },
    { 'H', "Halt Auction" },
    { 'V', "Volatility Auction" },
    { 0, NULL }
};

static unsigned
parse_iexequities_topssnap_auction_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_auction_type, tvb, offset, IEXEQUITIES_TOPSSNAP_AUCTION_TYPE_SIZE, ENC_ASCII);

    return offset + IEXEQUITIES_TOPSSNAP_AUCTION_TYPE_SIZE;
}

/* Authentication Token */
#define IEXEQUITIES_TOPSSNAP_AUTHENTICATION_TOKEN_SIZE 40

static unsigned
parse_iexequities_topssnap_authentication_token(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    char *text = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, IEXEQUITIES_TOPSSNAP_AUTHENTICATION_TOKEN_SIZE, ENC_ASCII);

    /* The spaces filling the field out are no part of the value */
    text = g_strchomp(text);

    proto_tree_add_string(tree, hf_iexequities_topssnap_authentication_token, tvb, offset, IEXEQUITIES_TOPSSNAP_AUTHENTICATION_TOKEN_SIZE, text);

    return offset + IEXEQUITIES_TOPSSNAP_AUTHENTICATION_TOKEN_SIZE;
}

/* Bid Price */
#define IEXEQUITIES_TOPSSNAP_BID_PRICE_SIZE 8

static unsigned
parse_iexequities_topssnap_bid_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_bid_price, tvb, offset, IEXEQUITIES_TOPSSNAP_BID_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_BID_PRICE_SIZE;
}

/* Bid Size */
#define IEXEQUITIES_TOPSSNAP_BID_SIZE_SIZE 4

static unsigned
parse_iexequities_topssnap_bid_size(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_bid_size, tvb, offset, IEXEQUITIES_TOPSSNAP_BID_SIZE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_BID_SIZE_SIZE;
}

/* Channel Id */
#define IEXEQUITIES_TOPSSNAP_CHANNEL_ID_SIZE 4

static unsigned
parse_iexequities_topssnap_channel_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_channel_id, tvb, offset, IEXEQUITIES_TOPSSNAP_CHANNEL_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_CHANNEL_ID_SIZE;
}

/* Collar Reference Price */
#define IEXEQUITIES_TOPSSNAP_COLLAR_REFERENCE_PRICE_SIZE 8

static unsigned
parse_iexequities_topssnap_collar_reference_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_collar_reference_price, tvb, offset, IEXEQUITIES_TOPSSNAP_COLLAR_REFERENCE_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_COLLAR_REFERENCE_PRICE_SIZE;
}

/* Detail */
#define IEXEQUITIES_TOPSSNAP_DETAIL_SIZE 1

static const value_string iexequities_topssnap_detail_vals[] = {
    { ' ', "No Price Test In Place" },
    { 'A', "Activated" },
    { 'C', "Continued" },
    { 'D', "Deactivated" },
    { 'N', "Not Available" },
    { 0, NULL }
};

static unsigned
parse_iexequities_topssnap_detail(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_detail, tvb, offset, IEXEQUITIES_TOPSSNAP_DETAIL_SIZE, ENC_ASCII);

    return offset + IEXEQUITIES_TOPSSNAP_DETAIL_SIZE;
}

/* Extension Number */
#define IEXEQUITIES_TOPSSNAP_EXTENSION_NUMBER_SIZE 1

static unsigned
parse_iexequities_topssnap_extension_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_extension_number, tvb, offset, IEXEQUITIES_TOPSSNAP_EXTENSION_NUMBER_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_EXTENSION_NUMBER_SIZE;
}

/* First Message Sequence Number */
#define IEXEQUITIES_TOPSSNAP_FIRST_MESSAGE_SEQUENCE_NUMBER_SIZE 8

static unsigned
parse_iexequities_topssnap_first_message_sequence_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_first_message_sequence_number, tvb, offset, IEXEQUITIES_TOPSSNAP_FIRST_MESSAGE_SEQUENCE_NUMBER_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_FIRST_MESSAGE_SEQUENCE_NUMBER_SIZE;
}

/* Iex Tp Message Block Length */
#define IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_BLOCK_LENGTH_SIZE 2

static unsigned
parse_iexequities_topssnap_iex_tp_message_block_length(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_iex_tp_message_block_length, tvb, offset, IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_BLOCK_LENGTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_BLOCK_LENGTH_SIZE;
}

/* Iex Tp Message Length */
#define IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_LENGTH_SIZE 2

static unsigned
parse_iexequities_topssnap_iex_tp_message_length(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_iex_tp_message_length, tvb, offset, IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_LENGTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_LENGTH_SIZE;
}

/* Iex Tp Message Type values the dispatch switches on */
#define IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_SYSTEM_EVENT                 'S'
#define IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_SECURITY_DIRECTORY           'D'
#define IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_TRADING_STATUS               'H'
#define IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_RETAIL_LIQUIDITY_INDICATOR   'I'
#define IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_OPERATIONAL_HALT_STATUS      'O'
#define IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_SHORT_SALE_PRICE_TEST_STATUS 'P'
#define IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_QUOTE_UPDATE                 'Q'
#define IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_TRADE_REPORT                 'T'
#define IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_OFFICIAL_PRICE               'X'
#define IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_TRADE_BREAK                  'B'
#define IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_AUCTION_INFORMATION          'A'

/* Iex Tp Message Type */
#define IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_SIZE 1

static const value_string iexequities_topssnap_iex_tp_message_type_vals[] = {
    { IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_SECURITY_DIRECTORY, "Security Directory Message" },
    { IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_TRADING_STATUS, "Trading Status Message" },
    { IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_RETAIL_LIQUIDITY_INDICATOR, "Retail Liquidity Indicator Message" },
    { IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_OPERATIONAL_HALT_STATUS, "Operational Halt Status Message" },
    { IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_SHORT_SALE_PRICE_TEST_STATUS, "Short Sale Price Test Status Message" },
    { IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_QUOTE_UPDATE, "Quote Update Message" },
    { IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_TRADE_REPORT, "Trade Report Message" },
    { IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_OFFICIAL_PRICE, "Official Price Message" },
    { IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_TRADE_BREAK, "Trade Break Message" },
    { IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_AUCTION_INFORMATION, "Auction Information Message" },
    { 0, NULL }
};

static unsigned
parse_iexequities_topssnap_iex_tp_message_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_iex_tp_message_type, tvb, offset, IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_SIZE, ENC_ASCII);

    return offset + IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_SIZE;
}

/* Imbalance Shares */
#define IEXEQUITIES_TOPSSNAP_IMBALANCE_SHARES_SIZE 4

static unsigned
parse_iexequities_topssnap_imbalance_shares(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_imbalance_shares, tvb, offset, IEXEQUITIES_TOPSSNAP_IMBALANCE_SHARES_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_IMBALANCE_SHARES_SIZE;
}

/* Imbalance Side */
#define IEXEQUITIES_TOPSSNAP_IMBALANCE_SIDE_SIZE 1

static const value_string iexequities_topssnap_imbalance_side_vals[] = {
    { 'B', "Buy" },
    { 'S', "Sell" },
    { 'N', "None" },
    { 0, NULL }
};

static unsigned
parse_iexequities_topssnap_imbalance_side(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_imbalance_side, tvb, offset, IEXEQUITIES_TOPSSNAP_IMBALANCE_SIDE_SIZE, ENC_ASCII);

    return offset + IEXEQUITIES_TOPSSNAP_IMBALANCE_SIDE_SIZE;
}

/* Indicative Clearing Price */
#define IEXEQUITIES_TOPSSNAP_INDICATIVE_CLEARING_PRICE_SIZE 8

static unsigned
parse_iexequities_topssnap_indicative_clearing_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_indicative_clearing_price, tvb, offset, IEXEQUITIES_TOPSSNAP_INDICATIVE_CLEARING_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_INDICATIVE_CLEARING_PRICE_SIZE;
}

/* Lower Auction Collar */
#define IEXEQUITIES_TOPSSNAP_LOWER_AUCTION_COLLAR_SIZE 8

static unsigned
parse_iexequities_topssnap_lower_auction_collar(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_lower_auction_collar, tvb, offset, IEXEQUITIES_TOPSSNAP_LOWER_AUCTION_COLLAR_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_LOWER_AUCTION_COLLAR_SIZE;
}

/* Luld Tier */
#define IEXEQUITIES_TOPSSNAP_LULD_TIER_SIZE 1

static const value_string iexequities_topssnap_luld_tier_vals[] = {
    { 0, "Not Applicable" },
    { 1, "Tier 1 Nms Stock" },
    { 2, "Tier 2 Nms Stock" },
    { 0, NULL }
};

static unsigned
parse_iexequities_topssnap_luld_tier(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_luld_tier, tvb, offset, IEXEQUITIES_TOPSSNAP_LULD_TIER_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_LULD_TIER_SIZE;
}

/* Message Count */
#define IEXEQUITIES_TOPSSNAP_MESSAGE_COUNT_SIZE 2

static unsigned
parse_iexequities_topssnap_message_count(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_message_count, tvb, offset, IEXEQUITIES_TOPSSNAP_MESSAGE_COUNT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_MESSAGE_COUNT_SIZE;
}

/* Message Length */
#define IEXEQUITIES_TOPSSNAP_MESSAGE_LENGTH_SIZE 2

static unsigned
parse_iexequities_topssnap_message_length(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_message_length, tvb, offset, IEXEQUITIES_TOPSSNAP_MESSAGE_LENGTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_MESSAGE_LENGTH_SIZE;
}

/* Message Protocol Id */
#define IEXEQUITIES_TOPSSNAP_MESSAGE_PROTOCOL_ID_SIZE 2

static unsigned
parse_iexequities_topssnap_message_protocol_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_message_protocol_id, tvb, offset, IEXEQUITIES_TOPSSNAP_MESSAGE_PROTOCOL_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_MESSAGE_PROTOCOL_ID_SIZE;
}

/* Message Type values the dispatch switches on */
#define IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_SNAPSHOT_REQUEST 'r'
#define IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_ERROR_RESPONSE   'e'
#define IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_SNAPSHOT_START   's'
#define IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_SNAPSHOT_DATA    'd'
#define IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_SNAPSHOT_END     'x'

/* Message Type */
#define IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_SIZE 1

static const value_string iexequities_topssnap_message_type_vals[] = {
    { IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_SNAPSHOT_REQUEST, "Snapshot Request Message" },
    { IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_ERROR_RESPONSE, "Error Response Message" },
    { IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_SNAPSHOT_START, "Snapshot Start Message" },
    { IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_SNAPSHOT_DATA, "Snapshot Data Message" },
    { IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_SNAPSHOT_END, "Snapshot End Message" },
    { 0, NULL }
};

static unsigned
parse_iexequities_topssnap_message_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_message_type, tvb, offset, IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_SIZE, ENC_ASCII);

    return offset + IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_SIZE;
}

/* Minimum Sequence Number */
#define IEXEQUITIES_TOPSSNAP_MINIMUM_SEQUENCE_NUMBER_SIZE 8

static unsigned
parse_iexequities_topssnap_minimum_sequence_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_minimum_sequence_number, tvb, offset, IEXEQUITIES_TOPSSNAP_MINIMUM_SEQUENCE_NUMBER_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_MINIMUM_SEQUENCE_NUMBER_SIZE;
}

/* Official Price */
#define IEXEQUITIES_TOPSSNAP_OFFICIAL_PRICE_SIZE 8

static unsigned
parse_iexequities_topssnap_official_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_official_price, tvb, offset, IEXEQUITIES_TOPSSNAP_OFFICIAL_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_OFFICIAL_PRICE_SIZE;
}

/* Operational Halt Status */
#define IEXEQUITIES_TOPSSNAP_OPERATIONAL_HALT_STATUS_SIZE 1

static const value_string iexequities_topssnap_operational_halt_status_vals[] = {
    { 'O', "Iex Specific Operational Trading Halt" },
    { 'N', "Not Operationally Halted On Iex" },
    { 0, NULL }
};

static unsigned
parse_iexequities_topssnap_operational_halt_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_operational_halt_status, tvb, offset, IEXEQUITIES_TOPSSNAP_OPERATIONAL_HALT_STATUS_SIZE, ENC_ASCII);

    return offset + IEXEQUITIES_TOPSSNAP_OPERATIONAL_HALT_STATUS_SIZE;
}

/* Paired Shares */
#define IEXEQUITIES_TOPSSNAP_PAIRED_SHARES_SIZE 4

static unsigned
parse_iexequities_topssnap_paired_shares(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_paired_shares, tvb, offset, IEXEQUITIES_TOPSSNAP_PAIRED_SHARES_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_PAIRED_SHARES_SIZE;
}

/* Payload Length */
#define IEXEQUITIES_TOPSSNAP_PAYLOAD_LENGTH_SIZE 2

static unsigned
parse_iexequities_topssnap_payload_length(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_payload_length, tvb, offset, IEXEQUITIES_TOPSSNAP_PAYLOAD_LENGTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_PAYLOAD_LENGTH_SIZE;
}

/* Price */
#define IEXEQUITIES_TOPSSNAP_PRICE_SIZE 8

static unsigned
parse_iexequities_topssnap_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_price, tvb, offset, IEXEQUITIES_TOPSSNAP_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_PRICE_SIZE;
}

/* Price Type */
#define IEXEQUITIES_TOPSSNAP_PRICE_TYPE_SIZE 1

static const value_string iexequities_topssnap_price_type_vals[] = {
    { 'Q', "Iex Official Opening Price" },
    { 'M', "Iex Official Closing Price" },
    { 0, NULL }
};

static unsigned
parse_iexequities_topssnap_price_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_price_type, tvb, offset, IEXEQUITIES_TOPSSNAP_PRICE_TYPE_SIZE, ENC_ASCII);

    return offset + IEXEQUITIES_TOPSSNAP_PRICE_TYPE_SIZE;
}

/* Reason */
#define IEXEQUITIES_TOPSSNAP_REASON_SIZE 4

static unsigned
parse_iexequities_topssnap_reason(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    char *text = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, IEXEQUITIES_TOPSSNAP_REASON_SIZE, ENC_ASCII);

    /* The spaces filling the field out are no part of the value */
    text = g_strchomp(text);

    proto_tree_add_string(tree, hf_iexequities_topssnap_reason, tvb, offset, IEXEQUITIES_TOPSSNAP_REASON_SIZE, text);

    return offset + IEXEQUITIES_TOPSSNAP_REASON_SIZE;
}

/* Reference Price */
#define IEXEQUITIES_TOPSSNAP_REFERENCE_PRICE_SIZE 8

static unsigned
parse_iexequities_topssnap_reference_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_reference_price, tvb, offset, IEXEQUITIES_TOPSSNAP_REFERENCE_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_REFERENCE_PRICE_SIZE;
}

/* Reject Reason Code */
#define IEXEQUITIES_TOPSSNAP_REJECT_REASON_CODE_SIZE 1

static const value_string iexequities_topssnap_reject_reason_code_vals[] = {
    { 'A', "Authentication Failure" },
    { 'C', "Incorrect Channel Id" },
    { 'E', "Snapshot Request Already Active" },
    { 'Q', "Quota Exceeded" },
    { 'R', "Snapshot Not Yet Available" },
    { 'S', "Incorrect Session Id" },
    { 'U', "Unknown Message" },
    { 0, NULL }
};

static unsigned
parse_iexequities_topssnap_reject_reason_code(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_reject_reason_code, tvb, offset, IEXEQUITIES_TOPSSNAP_REJECT_REASON_CODE_SIZE, ENC_ASCII);

    return offset + IEXEQUITIES_TOPSSNAP_REJECT_REASON_CODE_SIZE;
}

/* Reserved */
#define IEXEQUITIES_TOPSSNAP_RESERVED_SIZE 1

static unsigned
parse_iexequities_topssnap_reserved(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    if (iexequities_topssnap_show_padding) {
        proto_tree_add_item(tree, hf_iexequities_topssnap_reserved, tvb, offset, IEXEQUITIES_TOPSSNAP_RESERVED_SIZE, ENC_NA);
    }

    return offset + IEXEQUITIES_TOPSSNAP_RESERVED_SIZE;
}

/* Retail Liquidity Indicator */
#define IEXEQUITIES_TOPSSNAP_RETAIL_LIQUIDITY_INDICATOR_SIZE 1

static const value_string iexequities_topssnap_retail_liquidity_indicator_vals[] = {
    { ' ', "Not Applicable" },
    { 'A', "Buy Interest" },
    { 'B', "Sell Interest" },
    { 'C', "Buy And Sell Interest" },
    { 0, NULL }
};

static unsigned
parse_iexequities_topssnap_retail_liquidity_indicator(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_retail_liquidity_indicator, tvb, offset, IEXEQUITIES_TOPSSNAP_RETAIL_LIQUIDITY_INDICATOR_SIZE, ENC_ASCII);

    return offset + IEXEQUITIES_TOPSSNAP_RETAIL_LIQUIDITY_INDICATOR_SIZE;
}

/* Round Lot Size */
#define IEXEQUITIES_TOPSSNAP_ROUND_LOT_SIZE_SIZE 4

static unsigned
parse_iexequities_topssnap_round_lot_size(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_round_lot_size, tvb, offset, IEXEQUITIES_TOPSSNAP_ROUND_LOT_SIZE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_ROUND_LOT_SIZE_SIZE;
}

/* Scheduled Auction Time */
#define IEXEQUITIES_TOPSSNAP_SCHEDULED_AUCTION_TIME_SIZE 4

static unsigned
parse_iexequities_topssnap_scheduled_auction_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_scheduled_auction_time, tvb, offset, IEXEQUITIES_TOPSSNAP_SCHEDULED_AUCTION_TIME_SIZE, ENC_TIME_SECS | ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_SCHEDULED_AUCTION_TIME_SIZE;
}

/* Send Time */
#define IEXEQUITIES_TOPSSNAP_SEND_TIME_SIZE 8

static unsigned
parse_iexequities_topssnap_send_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_send_time, tvb, offset, IEXEQUITIES_TOPSSNAP_SEND_TIME_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_SEND_TIME_SIZE;
}

/* Session Id */
#define IEXEQUITIES_TOPSSNAP_SESSION_ID_SIZE 4

static unsigned
parse_iexequities_topssnap_session_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_session_id, tvb, offset, IEXEQUITIES_TOPSSNAP_SESSION_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_SESSION_ID_SIZE;
}

/* Short Sale Price Test Status */
#define IEXEQUITIES_TOPSSNAP_SHORT_SALE_PRICE_TEST_STATUS_SIZE 1

static const value_string iexequities_topssnap_short_sale_price_test_status_vals[] = {
    { 0, "Not In Effect" },
    { 1, "In Effect" },
    { 0, NULL }
};

static unsigned
parse_iexequities_topssnap_short_sale_price_test_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_short_sale_price_test_status, tvb, offset, IEXEQUITIES_TOPSSNAP_SHORT_SALE_PRICE_TEST_STATUS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_SHORT_SALE_PRICE_TEST_STATUS_SIZE;
}

/* Size */
#define IEXEQUITIES_TOPSSNAP_SIZE_SIZE 4

static unsigned
parse_iexequities_topssnap_size(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_size, tvb, offset, IEXEQUITIES_TOPSSNAP_SIZE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_SIZE_SIZE;
}

/* Snapshot Length */
#define IEXEQUITIES_TOPSSNAP_SNAPSHOT_LENGTH_SIZE 8

static unsigned
parse_iexequities_topssnap_snapshot_length(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_snapshot_length, tvb, offset, IEXEQUITIES_TOPSSNAP_SNAPSHOT_LENGTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_SNAPSHOT_LENGTH_SIZE;
}

/* Snapshot Sequence Number */
#define IEXEQUITIES_TOPSSNAP_SNAPSHOT_SEQUENCE_NUMBER_SIZE 8

static unsigned
parse_iexequities_topssnap_snapshot_sequence_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_snapshot_sequence_number, tvb, offset, IEXEQUITIES_TOPSSNAP_SNAPSHOT_SEQUENCE_NUMBER_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_SNAPSHOT_SEQUENCE_NUMBER_SIZE;
}

/* Stream Offset */
#define IEXEQUITIES_TOPSSNAP_STREAM_OFFSET_SIZE 8

static unsigned
parse_iexequities_topssnap_stream_offset(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_stream_offset, tvb, offset, IEXEQUITIES_TOPSSNAP_STREAM_OFFSET_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_STREAM_OFFSET_SIZE;
}

/* Symbol */
#define IEXEQUITIES_TOPSSNAP_SYMBOL_SIZE 8

static unsigned
parse_iexequities_topssnap_symbol(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    char *text = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, IEXEQUITIES_TOPSSNAP_SYMBOL_SIZE, ENC_ASCII);

    /* The spaces filling the field out are no part of the value */
    text = g_strchomp(text);

    proto_tree_add_string(tree, hf_iexequities_topssnap_symbol, tvb, offset, IEXEQUITIES_TOPSSNAP_SYMBOL_SIZE, text);

    return offset + IEXEQUITIES_TOPSSNAP_SYMBOL_SIZE;
}

/* System Event */
#define IEXEQUITIES_TOPSSNAP_SYSTEM_EVENT_SIZE 1

static const value_string iexequities_topssnap_system_event_vals[] = {
    { 'O', "Start Of Messages" },
    { 'S', "Start Of System Hours" },
    { 'R', "Start Of Regular Market Hours" },
    { 'M', "End Of Regular Market Hours" },
    { 'E', "End Of System Hours" },
    { 'C', "End Of Messages" },
    { 0, NULL }
};

static unsigned
parse_iexequities_topssnap_system_event(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_system_event, tvb, offset, IEXEQUITIES_TOPSSNAP_SYSTEM_EVENT_SIZE, ENC_ASCII);

    return offset + IEXEQUITIES_TOPSSNAP_SYSTEM_EVENT_SIZE;
}

/* Timestamp */
#define IEXEQUITIES_TOPSSNAP_TIMESTAMP_SIZE 8

static unsigned
parse_iexequities_topssnap_timestamp(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_timestamp, tvb, offset, IEXEQUITIES_TOPSSNAP_TIMESTAMP_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_TIMESTAMP_SIZE;
}

/* Trade Id */
#define IEXEQUITIES_TOPSSNAP_TRADE_ID_SIZE 8

static unsigned
parse_iexequities_topssnap_trade_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_trade_id, tvb, offset, IEXEQUITIES_TOPSSNAP_TRADE_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_TRADE_ID_SIZE;
}

/* Trading Status */
#define IEXEQUITIES_TOPSSNAP_TRADING_STATUS_SIZE 1

static const value_string iexequities_topssnap_trading_status_vals[] = {
    { 'H', "Trading Halted Across All Us Equity Markets" },
    { 'O', "Trading Halt Released Into An Order Acceptance Period On Iex" },
    { 'P', "Trading Paused And Order Acceptance Period On Iex" },
    { 'T', "Trading On Iex" },
    { 0, NULL }
};

static unsigned
parse_iexequities_topssnap_trading_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_trading_status, tvb, offset, IEXEQUITIES_TOPSSNAP_TRADING_STATUS_SIZE, ENC_ASCII);

    return offset + IEXEQUITIES_TOPSSNAP_TRADING_STATUS_SIZE;
}

/* Upper Auction Collar */
#define IEXEQUITIES_TOPSSNAP_UPPER_AUCTION_COLLAR_SIZE 8

static unsigned
parse_iexequities_topssnap_upper_auction_collar(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_upper_auction_collar, tvb, offset, IEXEQUITIES_TOPSSNAP_UPPER_AUCTION_COLLAR_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_UPPER_AUCTION_COLLAR_SIZE;
}

/* Version */
#define IEXEQUITIES_TOPSSNAP_VERSION_SIZE 1

static unsigned
parse_iexequities_topssnap_version(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_topssnap_version, tvb, offset, IEXEQUITIES_TOPSSNAP_VERSION_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_VERSION_SIZE;
}

/*
 * IexEquities Tops Structs
 */

/* Security Directory Flags */
#define IEXEQUITIES_TOPSSNAP_SECURITY_DIRECTORY_FLAGS_SIZE 1

static int * const iexequities_topssnap_security_directory_flags_fields[] = {
    &hf_iexequities_topssnap_test_security,
    &hf_iexequities_topssnap_when_issued,
    &hf_iexequities_topssnap_etp,
    &hf_iexequities_topssnap_unused_5,
    NULL
};

static unsigned
parse_iexequities_topssnap_security_directory_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_iexequities_topssnap_security_directory_flags,
        ett_iexequities_topssnap_security_directory_flags, iexequities_topssnap_security_directory_flags_fields, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_SECURITY_DIRECTORY_FLAGS_SIZE;
}

/* Quote Update Flags */
#define IEXEQUITIES_TOPSSNAP_QUOTE_UPDATE_FLAGS_SIZE 1

static int * const iexequities_topssnap_quote_update_flags_fields[] = {
    &hf_iexequities_topssnap_symbol_availability,
    &hf_iexequities_topssnap_market_session,
    &hf_iexequities_topssnap_unused_6,
    NULL
};

static unsigned
parse_iexequities_topssnap_quote_update_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_iexequities_topssnap_quote_update_flags,
        ett_iexequities_topssnap_quote_update_flags, iexequities_topssnap_quote_update_flags_fields, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_QUOTE_UPDATE_FLAGS_SIZE;
}

/* Sale Condition Flags */
#define IEXEQUITIES_TOPSSNAP_SALE_CONDITION_FLAGS_SIZE 1

static int * const iexequities_topssnap_sale_condition_flags_fields[] = {
    &hf_iexequities_topssnap_intermarket_sweep,
    &hf_iexequities_topssnap_extended_hours,
    &hf_iexequities_topssnap_odd_lot,
    &hf_iexequities_topssnap_trade_through_exempt,
    &hf_iexequities_topssnap_single_price_cross_trade,
    &hf_iexequities_topssnap_unused_3,
    NULL
};

static unsigned
parse_iexequities_topssnap_sale_condition_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_iexequities_topssnap_sale_condition_flags,
        ett_iexequities_topssnap_sale_condition_flags, iexequities_topssnap_sale_condition_flags_fields, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_TOPSSNAP_SALE_CONDITION_FLAGS_SIZE;
}

/* Message and group dissect methods */
static unsigned dissect_iexequities_topssnap_message_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_topssnap_snapshot_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_topssnap_error_response(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_topssnap_snapshot_start(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_topssnap_snapshot_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_topssnap_iextp_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_topssnap_snapshot_end(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_topssnap_system_event(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_topssnap_security_directory(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_topssnap_trading_status(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_topssnap_retail_liquidity_indicator(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_topssnap_operational_halt_status(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_topssnap_short_sale_price_test_status(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_topssnap_quote_update(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_topssnap_trade_report(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_topssnap_official_price(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_topssnap_trade_break(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_topssnap_auction_information(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_topssnap_message_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
static unsigned dissect_iexequities_topssnap_iex_tp_message_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t iex_tp_message_type);

/* Message Header */
static unsigned
dissect_iexequities_topssnap_message_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (iexequities_topssnap_show_headers) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_iexequities_topssnap_message_header, &item, "Message Header");
    }

    unsigned start = offset;

    offset = parse_iexequities_topssnap_message_length(tvb, pinfo, group, offset);
    offset = parse_iexequities_topssnap_message_type(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Snapshot Request Message */
static unsigned
dissect_iexequities_topssnap_snapshot_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_topssnap_authentication_token(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_channel_id(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_session_id(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_minimum_sequence_number(tvb, pinfo, tree, offset);

    return offset;
}

/* Error Response Message */
static unsigned
dissect_iexequities_topssnap_error_response(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_topssnap_reject_reason_code(tvb, pinfo, tree, offset);

    return offset;
}

/* Snapshot Start Message */
static unsigned
dissect_iexequities_topssnap_snapshot_start(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_topssnap_snapshot_length(tvb, pinfo, tree, offset);

    return offset;
}

/* Snapshot Data Message */
static unsigned
dissect_iexequities_topssnap_snapshot_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;

    offset = dissect_iexequities_topssnap_iextp_header(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_iex_tp_message_block_length(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_iex_tp_message_length(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_iex_tp_message_type(tvb, pinfo, tree, offset);

    uint32_t iex_tp_message_type = tvb_get_uint8(tvb, start + 44);

    offset = dissect_iexequities_topssnap_iex_tp_message_data(tvb, pinfo, tree, offset, iex_tp_message_type);

    return offset;
}

/* Iextp Header */
static unsigned
dissect_iexequities_topssnap_iextp_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (iexequities_topssnap_show_headers) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_iexequities_topssnap_iextp_header, &item, "Iextp Header");
    }

    unsigned start = offset;

    offset = parse_iexequities_topssnap_version(tvb, pinfo, group, offset);
    offset = parse_iexequities_topssnap_reserved(tvb, pinfo, group, offset);
    offset = parse_iexequities_topssnap_message_protocol_id(tvb, pinfo, group, offset);
    offset = parse_iexequities_topssnap_channel_id(tvb, pinfo, group, offset);
    offset = parse_iexequities_topssnap_session_id(tvb, pinfo, group, offset);
    offset = parse_iexequities_topssnap_payload_length(tvb, pinfo, group, offset);
    offset = parse_iexequities_topssnap_message_count(tvb, pinfo, group, offset);
    offset = parse_iexequities_topssnap_stream_offset(tvb, pinfo, group, offset);
    offset = parse_iexequities_topssnap_first_message_sequence_number(tvb, pinfo, group, offset);
    offset = parse_iexequities_topssnap_send_time(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Snapshot End Message */
static unsigned
dissect_iexequities_topssnap_snapshot_end(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_topssnap_snapshot_sequence_number(tvb, pinfo, tree, offset);

    return offset;
}

/* System Event Message */
static unsigned
dissect_iexequities_topssnap_system_event(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_topssnap_system_event(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_timestamp(tvb, pinfo, tree, offset);

    return offset;
}

/* Security Directory Message */
static unsigned
dissect_iexequities_topssnap_security_directory(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_topssnap_security_directory_flags(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_symbol(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_round_lot_size(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_adjusted_poc_price(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_luld_tier(tvb, pinfo, tree, offset);

    return offset;
}

/* Trading Status Message */
static unsigned
dissect_iexequities_topssnap_trading_status(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_topssnap_trading_status(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_symbol(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_reason(tvb, pinfo, tree, offset);

    return offset;
}

/* Retail Liquidity Indicator Message */
static unsigned
dissect_iexequities_topssnap_retail_liquidity_indicator(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_topssnap_retail_liquidity_indicator(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_symbol(tvb, pinfo, tree, offset);

    return offset;
}

/* Operational Halt Status Message */
static unsigned
dissect_iexequities_topssnap_operational_halt_status(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_topssnap_operational_halt_status(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_symbol(tvb, pinfo, tree, offset);

    return offset;
}

/* Short Sale Price Test Status Message */
static unsigned
dissect_iexequities_topssnap_short_sale_price_test_status(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_topssnap_short_sale_price_test_status(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_symbol(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_detail(tvb, pinfo, tree, offset);

    return offset;
}

/* Quote Update Message */
static unsigned
dissect_iexequities_topssnap_quote_update(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_topssnap_quote_update_flags(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_symbol(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_bid_size(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_bid_price(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_ask_price(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_ask_size(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Report Message */
static unsigned
dissect_iexequities_topssnap_trade_report(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_topssnap_sale_condition_flags(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_symbol(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_size(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_price(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_trade_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Official Price Message */
static unsigned
dissect_iexequities_topssnap_official_price(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_topssnap_price_type(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_symbol(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_official_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Break Message */
static unsigned
dissect_iexequities_topssnap_trade_break(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_topssnap_sale_condition_flags(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_symbol(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_size(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_price(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_trade_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Auction Information Message */
static unsigned
dissect_iexequities_topssnap_auction_information(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_topssnap_auction_type(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_symbol(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_paired_shares(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_reference_price(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_indicative_clearing_price(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_imbalance_shares(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_imbalance_side(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_extension_number(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_scheduled_auction_time(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_auction_book_clearing_price(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_collar_reference_price(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_lower_auction_collar(tvb, pinfo, tree, offset);
    offset = parse_iexequities_topssnap_upper_auction_collar(tvb, pinfo, tree, offset);

    return offset;
}

/*
 * IexEquities Tops Parse Trees, a dispatch per distinct branch definition
 */

static const value_string iexequities_topssnap_messages[] = {
    { IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_SNAPSHOT_REQUEST, "Snapshot Request Message" },
    { IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_ERROR_RESPONSE, "Error Response Message" },
    { IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_SNAPSHOT_START, "Snapshot Start Message" },
    { IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_SNAPSHOT_DATA, "Snapshot Data Message" },
    { IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_SNAPSHOT_END, "Snapshot End Message" },
    { 0, NULL }
};

/* Message Data: dispatch on message_type */
static unsigned
dissect_iexequities_topssnap_message_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type)
{
    switch (message_type) {
    case IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_SNAPSHOT_REQUEST:
        return dissect_iexequities_topssnap_snapshot_request(tvb, pinfo, tree, offset);
    case IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_ERROR_RESPONSE:
        return dissect_iexequities_topssnap_error_response(tvb, pinfo, tree, offset);
    case IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_SNAPSHOT_START:
        return dissect_iexequities_topssnap_snapshot_start(tvb, pinfo, tree, offset);
    case IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_SNAPSHOT_DATA:
        return dissect_iexequities_topssnap_snapshot_data(tvb, pinfo, tree, offset);
    case IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_SNAPSHOT_END:
        return dissect_iexequities_topssnap_snapshot_end(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string iexequities_topssnap_iex_tp_message_data_messages[] = {
    { IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_SECURITY_DIRECTORY, "Security Directory Message" },
    { IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_TRADING_STATUS, "Trading Status Message" },
    { IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_RETAIL_LIQUIDITY_INDICATOR, "Retail Liquidity Indicator Message" },
    { IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_OPERATIONAL_HALT_STATUS, "Operational Halt Status Message" },
    { IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_SHORT_SALE_PRICE_TEST_STATUS, "Short Sale Price Test Status Message" },
    { IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_QUOTE_UPDATE, "Quote Update Message" },
    { IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_TRADE_REPORT, "Trade Report Message" },
    { IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_OFFICIAL_PRICE, "Official Price Message" },
    { IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_TRADE_BREAK, "Trade Break Message" },
    { IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_AUCTION_INFORMATION, "Auction Information Message" },
    { 0, NULL }
};

/* Iex Tp Message Data: dispatch on iex_tp_message_type */
static unsigned
dissect_iexequities_topssnap_iex_tp_message_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t iex_tp_message_type)
{
    switch (iex_tp_message_type) {
    case IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_iexequities_topssnap_system_event(tvb, pinfo, tree, offset);
    case IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_SECURITY_DIRECTORY:
        return dissect_iexequities_topssnap_security_directory(tvb, pinfo, tree, offset);
    case IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_TRADING_STATUS:
        return dissect_iexequities_topssnap_trading_status(tvb, pinfo, tree, offset);
    case IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_RETAIL_LIQUIDITY_INDICATOR:
        return dissect_iexequities_topssnap_retail_liquidity_indicator(tvb, pinfo, tree, offset);
    case IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_OPERATIONAL_HALT_STATUS:
        return dissect_iexequities_topssnap_operational_halt_status(tvb, pinfo, tree, offset);
    case IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_SHORT_SALE_PRICE_TEST_STATUS:
        return dissect_iexequities_topssnap_short_sale_price_test_status(tvb, pinfo, tree, offset);
    case IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_QUOTE_UPDATE:
        return dissect_iexequities_topssnap_quote_update(tvb, pinfo, tree, offset);
    case IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_TRADE_REPORT:
        return dissect_iexequities_topssnap_trade_report(tvb, pinfo, tree, offset);
    case IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_OFFICIAL_PRICE:
        return dissect_iexequities_topssnap_official_price(tvb, pinfo, tree, offset);
    case IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_TRADE_BREAK:
        return dissect_iexequities_topssnap_trade_break(tvb, pinfo, tree, offset);
    case IEXEQUITIES_TOPSSNAP_IEX_TP_MESSAGE_TYPE_AUCTION_INFORMATION:
        return dissect_iexequities_topssnap_auction_information(tvb, pinfo, tree, offset);
    }

    return offset;
}

/* Show preference of the dispatched message */
static bool
iexequities_topssnap_show(uint32_t message_type)
{
    switch (message_type) {
    case IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_SNAPSHOT_REQUEST:
        return iexequities_topssnap_show_application_messages;
    case IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_ERROR_RESPONSE:
        return iexequities_topssnap_show_application_messages;
    case IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_SNAPSHOT_START:
        return iexequities_topssnap_show_application_messages;
    case IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_SNAPSHOT_DATA:
        return iexequities_topssnap_show_application_messages;
    case IEXEQUITIES_TOPSSNAP_MESSAGE_TYPE_SNAPSHOT_END:
        return iexequities_topssnap_show_application_messages;
    }

    return true;
}

typedef struct iexequities_topssnap_parse iexequities_topssnap_parse;

struct iexequities_topssnap_parse {
    const value_string *messages;
    unsigned (*dissect)(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
};

static const iexequities_topssnap_parse iexequities_topssnap_parse_v16 = { iexequities_topssnap_messages, dissect_iexequities_topssnap_message_data };

/* Parse tree of the selected version */
static const iexequities_topssnap_parse *
iexequities_topssnap_parse_for(int version)
{
    switch (version) {
    default:
        return &iexequities_topssnap_parse_v16;
    }
}

/* IexEquities Tops message size adjusts the declared length */
#define IEXEQUITIES_TOPSSNAP_MESSAGE_ADJUSTMENT 2

/* One length prefixed message, returns the consumed size */
static unsigned
dissect_iexequities_topssnap_message(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const iexequities_topssnap_parse *parse)
{
    uint32_t message_length = tvb_get_letohs(tvb, offset);
    uint32_t message_type = tvb_get_uint8(tvb, offset + 2);

    const char *name = val_to_str(pinfo->pool, message_type, parse->messages, "Unknown (%u)");

    proto_tree *message = tree;

    if (iexequities_topssnap_show(message_type)) {
        message = proto_tree_add_subtree(tree, tvb, offset, message_length + IEXEQUITIES_TOPSSNAP_MESSAGE_ADJUSTMENT, ett_iexequities_topssnap_message, NULL, name);
    }

    unsigned position = offset;

    position = dissect_iexequities_topssnap_message_header(tvb, pinfo, message, position);

    position = parse->dissect(tvb, pinfo, message, position, message_type);

    /* The parsed fields must account for the declared length exactly */
    if (position != offset + message_length + IEXEQUITIES_TOPSSNAP_MESSAGE_ADJUSTMENT) {
        expert_add_info(pinfo, message, &ei_iexequities_topssnap_length);
    }

    /* A message of no length would be read again from the same place: the packet ends here */
    if (message_length + IEXEQUITIES_TOPSSNAP_MESSAGE_ADJUSTMENT == 0) {
        return tvb_reported_length(tvb) - offset;
    }

    return message_length + IEXEQUITIES_TOPSSNAP_MESSAGE_ADJUSTMENT;
}

/* Framed messages to the end of the stream, a partial
   frame asks the transport for its remaining bytes */
static unsigned
dissect_iexequities_topssnap_messages(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const iexequities_topssnap_parse *parse)
{
    uint32_t messages = 0;

    while (offset < tvb_reported_length(tvb)) {
        unsigned remaining = tvb_reported_length(tvb) - offset;

        if (remaining < 2) {
            pinfo->desegment_offset = (int)offset;
            pinfo->desegment_len = DESEGMENT_ONE_MORE_SEGMENT;
            if (messages > 0) { col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u SNAP %s", messages, plurality(messages, "Message", "Messages")); }
            return tvb_captured_length(tvb);
        }

        unsigned frame = tvb_get_letohs(tvb, offset) + IEXEQUITIES_TOPSSNAP_MESSAGE_ADJUSTMENT;

        if (frame < 2) {
            break;
        }

        if (remaining < frame) {
            pinfo->desegment_offset = (int)offset;
            pinfo->desegment_len = frame - remaining;
            if (messages > 0) { col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u SNAP %s", messages, plurality(messages, "Message", "Messages")); }
            return tvb_captured_length(tvb);
        }

        offset += dissect_iexequities_topssnap_message(tvb, pinfo, tree, offset, parse);
        messages++;
    }

    col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u SNAP %s", messages, plurality(messages, "Message", "Messages"));

    return offset;
}

/* Packet: header then counted messages */
static int
dissect_iexequities_topssnap(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    col_set_str(pinfo->cinfo, COL_PROTOCOL, "IEXEQUITIES/TOPSSNAP");
    col_clear(pinfo->cinfo, COL_INFO);

    proto_item *item = proto_tree_add_item(tree, proto_iexequities_topssnap, tvb, 0, -1, ENC_NA);
    proto_tree *packet = proto_item_add_subtree(item, ett_iexequities_topssnap);

    uint64_t seconds = (uint64_t)pinfo->abs_ts.secs;
    int version = iexequities_topssnap_version(seconds);

    proto_item_append_text(item, " %s", iexequities_topssnap_version_name(version));

    const iexequities_topssnap_parse *parse = iexequities_topssnap_parse_for(version);
    unsigned position = 0;

    position = dissect_iexequities_topssnap_messages(tvb, pinfo, packet, position, parse);

    return (int)position;
}

/* The fewest bytes any frame of the protocol holds, a header without messages */
#define IEXEQUITIES_TOPSSNAP_MINIMUM_SIZE 3

/* The frame travels on a port the feed is assigned, the ports are the
   deployment's and held by preference */
static bool
iexequities_topssnap_heur_port(packet_info *pinfo)
{
    return value_is_in_range(iexequities_topssnap_pref_ports, pinfo->destport)
        || value_is_in_range(iexequities_topssnap_pref_ports, pinfo->srcport);
}

/* The first frame's declared length fits the stream */
static bool
iexequities_topssnap_heur_frame(tvbuff_t *tvb)
{
    int frame = (int)(tvb_get_letohs(tvb, 0) + IEXEQUITIES_TOPSSNAP_MESSAGE_ADJUSTMENT);

    return frame >= IEXEQUITIES_TOPSSNAP_HEADER_SIZE && frame <= (int)tvb_reported_length(tvb);
}

/* Does the frame pass every test of Packet? */
static bool
iexequities_topssnap_heur_accepts(tvbuff_t *tvb, packet_info *pinfo)
{
    if (!iexequities_topssnap_heur_port(pinfo)) {
        return false;
    }

    if (!iexequities_topssnap_heur_frame(tvb)) {
        return false;
    }

    return true;
}

/* Recognize the protocol by the port it travels on */
static bool
dissect_iexequities_topssnap_heur(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    if (tvb_captured_length(tvb) < IEXEQUITIES_TOPSSNAP_MINIMUM_SIZE) {
        return false;
    }

    if (!iexequities_topssnap_heur_accepts(tvb, pinfo)) {
        return false;
    }

    dissect_iexequities_topssnap(tvb, pinfo, tree, data);

    return true;
}

/*
 * IexEquities Tops Registration
 */

void
proto_register_iexequities_topssnap(void)
{
    static hf_register_info hf[] = {

        /* Fields */
        { &hf_iexequities_topssnap_adjusted_poc_price,
            { "Adjusted Poc Price",
              "iexequities.topssnap.adjustedpocprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(iexequities_topssnap_format_decimal_4_64),
              0x0,
              "Corporate action adjusted previous official closing price",
              HFILL } },
        { &hf_iexequities_topssnap_ask_price,
            { "Ask Price",
              "iexequities.topssnap.askprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(iexequities_topssnap_format_decimal_4_64),
              0x0,
              "Best quoted ask price",
              HFILL } },
        { &hf_iexequities_topssnap_ask_size,
            { "Ask Size",
              "iexequities.topssnap.asksize",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Aggregate quoted best ask size",
              HFILL } },
        { &hf_iexequities_topssnap_auction_book_clearing_price,
            { "Auction Book Clearing Price",
              "iexequities.topssnap.auctionbookclearingprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(iexequities_topssnap_format_decimal_4_64),
              0x0,
              "Clearing price using orders on the Auction Book",
              HFILL } },
        { &hf_iexequities_topssnap_auction_type,
            { "Auction Type",
              "iexequities.topssnap.auctiontype",
              FT_CHAR,
              BASE_HEX,
              VALS(iexequities_topssnap_auction_type_vals),
              0x0,
              "Auction type identifier",
              HFILL } },
        { &hf_iexequities_topssnap_authentication_token,
            { "Authentication Token",
              "iexequities.topssnap.authenticationtoken",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Token supplied by Iex Market Ops, left justified and space padded on the right",
              HFILL } },
        { &hf_iexequities_topssnap_bid_price,
            { "Bid Price",
              "iexequities.topssnap.bidprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(iexequities_topssnap_format_decimal_4_64),
              0x0,
              "Best quoted bid price",
              HFILL } },
        { &hf_iexequities_topssnap_bid_size,
            { "Bid Size",
              "iexequities.topssnap.bidsize",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Aggregate quoted best bid size",
              HFILL } },
        { &hf_iexequities_topssnap_channel_id,
            { "Channel Id",
              "iexequities.topssnap.channelid",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Channel identifier from the Tops feed IexTp header",
              HFILL } },
        { &hf_iexequities_topssnap_collar_reference_price,
            { "Collar Reference Price",
              "iexequities.topssnap.collarreferenceprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(iexequities_topssnap_format_decimal_4_64),
              0x0,
              "Reference priced used for the auction collar, if any",
              HFILL } },
        { &hf_iexequities_topssnap_detail,
            { "Detail",
              "iexequities.topssnap.detail",
              FT_CHAR,
              BASE_HEX,
              VALS(iexequities_topssnap_detail_vals),
              0x0,
              "Detail of the Reg. SHO short sale price test restriction status",
              HFILL } },
        { &hf_iexequities_topssnap_extension_number,
            { "Extension Number",
              "iexequities.topssnap.extensionnumber",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0x0,
              "Number of extensions an auction received",
              HFILL } },
        { &hf_iexequities_topssnap_first_message_sequence_number,
            { "First Message Sequence Number",
              "iexequities.topssnap.firstmessagesequencenumber",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "Sequence of the first message in the segment",
              HFILL } },
        { &hf_iexequities_topssnap_iex_tp_message_block_length,
            { "Iex Tp Message Block Length",
              "iexequities.topssnap.iextpmessageblocklength",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Length in bytes of the IexTp message block that follows this field: the IexTp Message Length field and the message",
              HFILL } },
        { &hf_iexequities_topssnap_iex_tp_message_length,
            { "Iex Tp Message Length",
              "iexequities.topssnap.iextpmessagelength",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Length of the wrapped Tops message in bytes not including this field",
              HFILL } },
        { &hf_iexequities_topssnap_iex_tp_message_type,
            { "Iex Tp Message Type",
              "iexequities.topssnap.iextpmessagetype",
              FT_CHAR,
              BASE_HEX,
              VALS(iexequities_topssnap_iex_tp_message_type_vals),
              0x0,
              "Code identifying the wrapped Tops message type",
              HFILL } },
        { &hf_iexequities_topssnap_imbalance_shares,
            { "Imbalance Shares",
              "iexequities.topssnap.imbalanceshares",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Number of unpaired shares at the Reference Price using orders on the Auction Book",
              HFILL } },
        { &hf_iexequities_topssnap_imbalance_side,
            { "Imbalance Side",
              "iexequities.topssnap.imbalanceside",
              FT_CHAR,
              BASE_HEX,
              VALS(iexequities_topssnap_imbalance_side_vals),
              0x0,
              "Side of the unpaired shares at the Reference Price using orders on the Auction Book",
              HFILL } },
        { &hf_iexequities_topssnap_indicative_clearing_price,
            { "Indicative Clearing Price",
              "iexequities.topssnap.indicativeclearingprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(iexequities_topssnap_format_decimal_4_64),
              0x0,
              "Clearing price using Eligible Auction Orders",
              HFILL } },
        { &hf_iexequities_topssnap_lower_auction_collar,
            { "Lower Auction Collar",
              "iexequities.topssnap.lowerauctioncollar",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(iexequities_topssnap_format_decimal_4_64),
              0x0,
              "Lower threshold price of the auction collar, if any",
              HFILL } },
        { &hf_iexequities_topssnap_luld_tier,
            { "Luld Tier",
              "iexequities.topssnap.luldtier",
              FT_UINT8,
              BASE_DEC,
              VALS(iexequities_topssnap_luld_tier_vals),
              0x0,
              "Indicates which Limit Up-Limit Down price band calculation parameter is to be used",
              HFILL } },
        { &hf_iexequities_topssnap_message_count,
            { "Message Count",
              "iexequities.topssnap.messagecount",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Number of messages in the payload",
              HFILL } },
        { &hf_iexequities_topssnap_message_length,
            { "Message Length",
              "iexequities.topssnap.messagelength",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Length of message in bytes not including this field",
              HFILL } },
        { &hf_iexequities_topssnap_message_protocol_id,
            { "Message Protocol Id",
              "iexequities.topssnap.messageprotocolid",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Unique identifier of the higher layer protocol",
              HFILL } },
        { &hf_iexequities_topssnap_message_type,
            { "Message Type",
              "iexequities.topssnap.messagetype",
              FT_CHAR,
              BASE_HEX,
              VALS(iexequities_topssnap_message_type_vals),
              0x0,
              "Code identifying this message type",
              HFILL } },
        { &hf_iexequities_topssnap_minimum_sequence_number,
            { "Minimum Sequence Number",
              "iexequities.topssnap.minimumsequencenumber",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "Minimum sequence number useable by the client, zero returns the latest snapshot available",
              HFILL } },
        { &hf_iexequities_topssnap_official_price,
            { "Official Price",
              "iexequities.topssnap.officialprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(iexequities_topssnap_format_decimal_4_64),
              0x0,
              "Official opening or closing price, as specified",
              HFILL } },
        { &hf_iexequities_topssnap_operational_halt_status,
            { "Operational Halt Status",
              "iexequities.topssnap.operationalhaltstatus",
              FT_CHAR,
              BASE_HEX,
              VALS(iexequities_topssnap_operational_halt_status_vals),
              0x0,
              "Operational halt status identifier",
              HFILL } },
        { &hf_iexequities_topssnap_paired_shares,
            { "Paired Shares",
              "iexequities.topssnap.pairedshares",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Number of shares paired at the Reference Price using orders on the Auction Book",
              HFILL } },
        { &hf_iexequities_topssnap_payload_length,
            { "Payload Length",
              "iexequities.topssnap.payloadlength",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Byte length of the payload",
              HFILL } },
        { &hf_iexequities_topssnap_price,
            { "Price",
              "iexequities.topssnap.price",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(iexequities_topssnap_format_decimal_4_64),
              0x0,
              "Trade price",
              HFILL } },
        { &hf_iexequities_topssnap_price_type,
            { "Price Type",
              "iexequities.topssnap.pricetype",
              FT_CHAR,
              BASE_HEX,
              VALS(iexequities_topssnap_price_type_vals),
              0x0,
              "Price type identifier",
              HFILL } },
        { &hf_iexequities_topssnap_reason,
            { "Reason",
              "iexequities.topssnap.reason",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Reason for the trading status change",
              HFILL } },
        { &hf_iexequities_topssnap_reference_price,
            { "Reference Price",
              "iexequities.topssnap.referenceprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(iexequities_topssnap_format_decimal_4_64),
              0x0,
              "Clearing price at or within the Reference Price Range using orders on the Auction Book",
              HFILL } },
        { &hf_iexequities_topssnap_reject_reason_code,
            { "Reject Reason Code",
              "iexequities.topssnap.rejectreasoncode",
              FT_CHAR,
              BASE_HEX,
              VALS(iexequities_topssnap_reject_reason_code_vals),
              0x0,
              "Reason the Snapshot Request was rejected",
              HFILL } },
        { &hf_iexequities_topssnap_reserved,
            { "Reserved",
              "iexequities.topssnap.reserved",
              FT_BYTES,
              BASE_NONE,
              NULL,
              0x0,
              "Reserved byte",
              HFILL } },
        { &hf_iexequities_topssnap_retail_liquidity_indicator,
            { "Retail Liquidity Indicator",
              "iexequities.topssnap.retailliquidityindicator",
              FT_CHAR,
              BASE_HEX,
              VALS(iexequities_topssnap_retail_liquidity_indicator_vals),
              0x0,
              "Retail Liquidity Indicator identifier",
              HFILL } },
        { &hf_iexequities_topssnap_round_lot_size,
            { "Round Lot Size",
              "iexequities.topssnap.roundlotsize",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Number of shares that represent a round lot",
              HFILL } },
        { &hf_iexequities_topssnap_scheduled_auction_time,
            { "Scheduled Auction Time",
              "iexequities.topssnap.scheduledauctiontime",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "Projected time of the auction match",
              HFILL } },
        { &hf_iexequities_topssnap_send_time,
            { "Send Time",
              "iexequities.topssnap.sendtime",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "Send time of segment",
              HFILL } },
        { &hf_iexequities_topssnap_session_id,
            { "Session Id",
              "iexequities.topssnap.sessionid",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Session identifier from the Tops feed IexTp header",
              HFILL } },
        { &hf_iexequities_topssnap_short_sale_price_test_status,
            { "Short Sale Price Test Status",
              "iexequities.topssnap.shortsalepriceteststatus",
              FT_UINT8,
              BASE_DEC,
              VALS(iexequities_topssnap_short_sale_price_test_status_vals),
              0x0,
              "Reg. SHO short sale price test restriction status",
              HFILL } },
        { &hf_iexequities_topssnap_size,
            { "Size",
              "iexequities.topssnap.size",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Trade volume",
              HFILL } },
        { &hf_iexequities_topssnap_snapshot_length,
            { "Snapshot Length",
              "iexequities.topssnap.snapshotlength",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "Length in bytes of the complete Snapshot Response including the Snapshot Start message, all Snapshot Data messages, and the Snapshot End message",
              HFILL } },
        { &hf_iexequities_topssnap_snapshot_sequence_number,
            { "Snapshot Sequence Number",
              "iexequities.topssnap.snapshotsequencenumber",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "Sequence at which the snapshot was created",
              HFILL } },
        { &hf_iexequities_topssnap_stream_offset,
            { "Stream Offset",
              "iexequities.topssnap.streamoffset",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "Byte offset of the data stream",
              HFILL } },
        { &hf_iexequities_topssnap_symbol,
            { "Symbol",
              "iexequities.topssnap.symbol",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Security identifier",
              HFILL } },
        { &hf_iexequities_topssnap_system_event,
            { "System Event",
              "iexequities.topssnap.systemevent",
              FT_CHAR,
              BASE_HEX,
              VALS(iexequities_topssnap_system_event_vals),
              0x0,
              "System event identifier",
              HFILL } },
        { &hf_iexequities_topssnap_timestamp,
            { "Timestamp",
              "iexequities.topssnap.timestamp",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "Time stamp of the system event",
              HFILL } },
        { &hf_iexequities_topssnap_trade_id,
            { "Trade Id",
              "iexequities.topssnap.tradeid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "IEX Generated Identifier",
              HFILL } },
        { &hf_iexequities_topssnap_trading_status,
            { "Trading Status",
              "iexequities.topssnap.tradingstatus",
              FT_CHAR,
              BASE_HEX,
              VALS(iexequities_topssnap_trading_status_vals),
              0x0,
              "Trading status identifier",
              HFILL } },
        { &hf_iexequities_topssnap_upper_auction_collar,
            { "Upper Auction Collar",
              "iexequities.topssnap.upperauctioncollar",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(iexequities_topssnap_format_decimal_4_64),
              0x0,
              "Upper threshold price of the auction collar, if any",
              HFILL } },
        { &hf_iexequities_topssnap_version,
            { "Version",
              "iexequities.topssnap.version",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0x0,
              "Version of transport specification",
              HFILL } },

        /* Bit Fields */
        { &hf_iexequities_topssnap_etp,
            { "Etp",
              "iexequities.topssnap.etp",
              FT_BOOLEAN,
              8,
              NULL,
              0x20,
              "Symbol is an ETP",
              HFILL } },
        { &hf_iexequities_topssnap_extended_hours,
            { "Extended Hours",
              "iexequities.topssnap.extendedhours",
              FT_BOOLEAN,
              8,
              NULL,
              0x40,
              "Extended Hours Trade",
              HFILL } },
        { &hf_iexequities_topssnap_intermarket_sweep,
            { "Intermarket Sweep",
              "iexequities.topssnap.intermarketsweep",
              FT_BOOLEAN,
              8,
              NULL,
              0x80,
              "Intermarket Sweep Order",
              HFILL } },
        { &hf_iexequities_topssnap_market_session,
            { "Market Session",
              "iexequities.topssnap.marketsession",
              FT_BOOLEAN,
              8,
              NULL,
              0x40,
              "Market Session Flag",
              HFILL } },
        { &hf_iexequities_topssnap_odd_lot,
            { "Odd Lot",
              "iexequities.topssnap.oddlot",
              FT_BOOLEAN,
              8,
              NULL,
              0x20,
              NULL,
              HFILL } },
        { &hf_iexequities_topssnap_single_price_cross_trade,
            { "Single Price Cross Trade",
              "iexequities.topssnap.singlepricecrosstrade",
              FT_BOOLEAN,
              8,
              NULL,
              0x08,
              "Trade resulting from a single-price cross",
              HFILL } },
        { &hf_iexequities_topssnap_symbol_availability,
            { "Symbol Availability",
              "iexequities.topssnap.symbolavailability",
              FT_BOOLEAN,
              8,
              NULL,
              0x80,
              "Symbol is halted, paused, or otherwise not available for trading on IEX",
              HFILL } },
        { &hf_iexequities_topssnap_test_security,
            { "Test Security",
              "iexequities.topssnap.testsecurity",
              FT_BOOLEAN,
              8,
              NULL,
              0x80,
              "Symbol is a test security",
              HFILL } },
        { &hf_iexequities_topssnap_trade_through_exempt,
            { "Trade Through Exempt",
              "iexequities.topssnap.tradethroughexempt",
              FT_BOOLEAN,
              8,
              NULL,
              0x10,
              "Trade is not subject to Rule 611",
              HFILL } },
        { &hf_iexequities_topssnap_unused_3,
            { "Unused 3",
              "iexequities.topssnap.unused3",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0x07,
              "Unused",
              HFILL } },
        { &hf_iexequities_topssnap_unused_5,
            { "Unused 5",
              "iexequities.topssnap.unused5",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0x1F,
              "Unused",
              HFILL } },
        { &hf_iexequities_topssnap_unused_6,
            { "Unused 6",
              "iexequities.topssnap.unused6",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0x3F,
              "Unused",
              HFILL } },
        { &hf_iexequities_topssnap_when_issued,
            { "When Issued",
              "iexequities.topssnap.whenissued",
              FT_BOOLEAN,
              8,
              NULL,
              0x40,
              "Symbol is a when issued security",
              HFILL } },

        /* Bitfields */
        { &hf_iexequities_topssnap_security_directory_flags,
            { "Security Directory Flags",
              "iexequities.topssnap.securitydirectoryflags",
              FT_UINT8,
              BASE_HEX,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_iexequities_topssnap_quote_update_flags,
            { "Quote Update Flags",
              "iexequities.topssnap.quoteupdateflags",
              FT_UINT8,
              BASE_HEX,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_iexequities_topssnap_sale_condition_flags,
            { "Sale Condition Flags",
              "iexequities.topssnap.saleconditionflags",
              FT_UINT8,
              BASE_HEX,
              NULL,
              0x0,
              NULL,
              HFILL } },
    };

    static int *ett[] = {
        &ett_iexequities_topssnap,
        &ett_iexequities_topssnap_header,
        &ett_iexequities_topssnap_message,
        &ett_iexequities_topssnap_security_directory_flags,
        &ett_iexequities_topssnap_quote_update_flags,
        &ett_iexequities_topssnap_sale_condition_flags,
        &ett_iexequities_topssnap_message_header,
        &ett_iexequities_topssnap_iextp_header,
    };

    static ei_register_info ei[] = {
        { &ei_iexequities_topssnap_length,
            { "iexequities.topssnap.length.invalid",
              PI_MALFORMED,
              PI_ERROR,
              "Message length does not account for the parsed fields",
              EXPFILL } },
    };

    proto_iexequities_topssnap = proto_register_protocol("IEX TOPS SNAP", "IEXEQUITIES/TOPSSNAP", "iexequities.topssnap");

    proto_register_field_array(proto_iexequities_topssnap, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    expert_module_t *expert_iexequities_topssnap = expert_register_protocol(proto_iexequities_topssnap);
    expert_register_field_array(expert_iexequities_topssnap, ei, array_length(ei));

    module_t *preferences = prefs_register_protocol(proto_iexequities_topssnap, NULL);

    prefs_register_enum_preference(
        preferences,
        "version",
        "Protocol version",
        "Version used when dissecting, Automatic selects by the packet send time",
        &iexequities_topssnap_pref_version,
        iexequities_topssnap_pref_version_vals,
        false);

    prefs_register_bool_preference(
        preferences,
        "show.headers",
        "Show Headers",
        "Show Headers in the protocol tree",
        &iexequities_topssnap_show_headers);

    prefs_register_bool_preference(
        preferences,
        "show.applicationmessages",
        "Show Application Messages",
        "Show Application Messages in the protocol tree",
        &iexequities_topssnap_show_application_messages);

    prefs_register_bool_preference(
        preferences,
        "show.padding",
        "Show Padding",
        "Show padding bytes in the protocol tree",
        &iexequities_topssnap_show_padding);

    prefs_register_uint_preference(
        preferences,
        "decimal.places",
        "Decimal places",
        "Decimal places shown for scaled fields, the default is the full wire precision",
        10,
        &iexequities_topssnap_pref_decimal_places);

    range_convert_str(
        wmem_epan_scope(),
        &iexequities_topssnap_pref_ports,
        IEXEQUITIES_TOPSSNAP_PORTS_PREFERENCE_DEFAULT,
        IEXEQUITIES_TOPSSNAP_PORTS_PREFERENCE_MAXIMUM);
    prefs_register_range_preference(
        preferences,
        "ports",
        "Ports",
        "Ports this feed arrives on, set to the ports the exchange assigned this deployment",
        &iexequities_topssnap_pref_ports,
        IEXEQUITIES_TOPSSNAP_PORTS_PREFERENCE_MAXIMUM);

    iexequities_topssnap_handle = register_dissector("iexequities.topssnap", dissect_iexequities_topssnap, proto_iexequities_topssnap);
}

void
proto_reg_handoff_iexequities_topssnap(void)
{
    heur_dissector_add("tcp", dissect_iexequities_topssnap_heur, "IEX TOPS SNAP over TCP",
        "iexequities_topssnap_tcp", proto_iexequities_topssnap, HEURISTIC_ENABLE);

    dissector_add_for_decode_as("tcp.port", iexequities_topssnap_handle);
}
