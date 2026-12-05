// packet-iexequities-deepsnap.c
/* packet-iexequities-deepsnap.c
 * Routines for IEX DEEP SNAP dissection
 *
 * Aggregated protocol versions: 1.6
 * Version selection: automatic by send time, or forced by preference
 *
 * Generated from the Omi binary model library
 *
 * Models:
 *   Iex.IexEquities.Deep.Snap.v1.6
 *
 * Authors: Omi Developers
 *
 * The Open Markets Initiative
 *   https://openmarketsinitiative.com
 *
 * Copyright (c) 2026 Scaled Sources LLC.
 *   https://www.scaledsources.com
 *
 * This dissector code is contributed by The Open Markets Initiative under
 * the license noted below.
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <config.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <epan/packet.h>
#include <epan/expert.h>
#include <epan/prefs.h>
#include <wsutil/array.h>

void proto_register_iexequities_deepsnap(void);
void proto_reg_handoff_iexequities_deepsnap(void);

static dissector_handle_t iexequities_deepsnap_handle;

static int proto_iexequities_deepsnap;

/*
 * IexEquities Deep Protocol
 */

#define IEXEQUITIES_DEEPSNAP_PROTOCOL_NAME "IEX DEEP SNAP"
#define IEXEQUITIES_DEEPSNAP_PROTOCOL_SHORT "IEXEQUITIES.DEEPSNAP"
#define IEXEQUITIES_DEEPSNAP_PROTOCOL_FILTER "iexequities.deepsnap"

/*
 * IexEquities Deep Header
 */

#define IEXEQUITIES_DEEPSNAP_HEADER_SIZE 3 /* Message */

/*
 * IexEquities Deep Field Handles
 */

static int hf_iexequities_deepsnap_adjusted_poc_price;
static int hf_iexequities_deepsnap_auction_book_clearing_price;
static int hf_iexequities_deepsnap_auction_type;
static int hf_iexequities_deepsnap_authentication_token;
static int hf_iexequities_deepsnap_channel_id;
static int hf_iexequities_deepsnap_collar_reference_price;
static int hf_iexequities_deepsnap_detail;
static int hf_iexequities_deepsnap_etp;
static int hf_iexequities_deepsnap_event_flags;
static int hf_iexequities_deepsnap_extended_hours;
static int hf_iexequities_deepsnap_extension_number;
static int hf_iexequities_deepsnap_first_message_sequence_number;
static int hf_iexequities_deepsnap_iex_tp_message_block_length;
static int hf_iexequities_deepsnap_iex_tp_message_length;
static int hf_iexequities_deepsnap_iex_tp_message_type;
static int hf_iexequities_deepsnap_imbalance_shares;
static int hf_iexequities_deepsnap_imbalance_side;
static int hf_iexequities_deepsnap_indicative_clearing_price;
static int hf_iexequities_deepsnap_intermarket_sweep;
static int hf_iexequities_deepsnap_lower_auction_collar;
static int hf_iexequities_deepsnap_luld_tier;
static int hf_iexequities_deepsnap_message_count;
static int hf_iexequities_deepsnap_message_length;
static int hf_iexequities_deepsnap_message_protocol_id;
static int hf_iexequities_deepsnap_message_type;
static int hf_iexequities_deepsnap_minimum_sequence_number;
static int hf_iexequities_deepsnap_odd_lot;
static int hf_iexequities_deepsnap_official_price;
static int hf_iexequities_deepsnap_operational_halt_status;
static int hf_iexequities_deepsnap_paired_shares;
static int hf_iexequities_deepsnap_payload_length;
static int hf_iexequities_deepsnap_price;
static int hf_iexequities_deepsnap_price_type;
static int hf_iexequities_deepsnap_reason;
static int hf_iexequities_deepsnap_reference_price;
static int hf_iexequities_deepsnap_reject_reason_code;
static int hf_iexequities_deepsnap_reserved;
static int hf_iexequities_deepsnap_retail_liquidity_indicator;
static int hf_iexequities_deepsnap_round_lot_size;
static int hf_iexequities_deepsnap_sale_condition_flags;
static int hf_iexequities_deepsnap_scheduled_auction_time;
static int hf_iexequities_deepsnap_security_directory_flags;
static int hf_iexequities_deepsnap_security_event;
static int hf_iexequities_deepsnap_send_time;
static int hf_iexequities_deepsnap_session_id;
static int hf_iexequities_deepsnap_short_sale_price_test_status;
static int hf_iexequities_deepsnap_single_price_cross_trade;
static int hf_iexequities_deepsnap_size;
static int hf_iexequities_deepsnap_snapshot_length;
static int hf_iexequities_deepsnap_snapshot_sequence_number;
static int hf_iexequities_deepsnap_stream_offset;
static int hf_iexequities_deepsnap_symbol;
static int hf_iexequities_deepsnap_system_event;
static int hf_iexequities_deepsnap_test_security;
static int hf_iexequities_deepsnap_timestamp;
static int hf_iexequities_deepsnap_trade_id;
static int hf_iexequities_deepsnap_trade_through_exempt;
static int hf_iexequities_deepsnap_trading_status;
static int hf_iexequities_deepsnap_unused_3;
static int hf_iexequities_deepsnap_unused_5;
static int hf_iexequities_deepsnap_upper_auction_collar;
static int hf_iexequities_deepsnap_version;
static int hf_iexequities_deepsnap_when_issued;

/*
 * IexEquities Deep Subtrees
 */

static int ett_iexequities_deepsnap;
static int ett_iexequities_deepsnap_header;
static int ett_iexequities_deepsnap_message;
static int ett_iexequities_deepsnap_security_directory_flags;
static int ett_iexequities_deepsnap_sale_condition_flags;
static int ett_iexequities_deepsnap_message_header;
static int ett_iexequities_deepsnap_iextp_header;

/*
 * IexEquities Deep Expert Information
 */

/* Message length does not account for the parsed fields */
#define IEXEQUITIES_DEEPSNAP_LENGTH_EXPERT_FILTER "iexequities.deepsnap.length.invalid"
#define IEXEQUITIES_DEEPSNAP_LENGTH_EXPERT_GROUP PI_MALFORMED
#define IEXEQUITIES_DEEPSNAP_LENGTH_EXPERT_SEVERITY PI_ERROR
#define IEXEQUITIES_DEEPSNAP_LENGTH_EXPERT_SUMMARY "Message length does not account for the parsed fields"

static expert_field ei_iexequities_deepsnap_length;

/*
 * IexEquities Deep Preferences
 */

#define IEXEQUITIES_DEEPSNAP_VERSION_PREFERENCE_NAME "version"
#define IEXEQUITIES_DEEPSNAP_VERSION_PREFERENCE_TITLE "Protocol version"
#define IEXEQUITIES_DEEPSNAP_VERSION_PREFERENCE_DESCRIPTION "Version used when dissecting, Automatic selects by the packet send time"

#define IEXEQUITIES_DEEPSNAP_VERSION_AUTOMATIC 0
#define IEXEQUITIES_DEEPSNAP_VERSION_1_6     1

static const enum_val_t iexequities_deepsnap_pref_version_vals[] = {
    { "automatic", "Automatic (by send time)", IEXEQUITIES_DEEPSNAP_VERSION_AUTOMATIC },
    { "v1.6", "1.6", IEXEQUITIES_DEEPSNAP_VERSION_1_6 },
    { NULL, NULL, 0 }
};

/* The version a frame was read with, for the protocol line */
static const char *
iexequities_deepsnap_version_name(int version)
{
    switch (version) {
    case IEXEQUITIES_DEEPSNAP_VERSION_1_6:
        return "1.6";
    }

    return "";
}

static int iexequities_deepsnap_pref_version = IEXEQUITIES_DEEPSNAP_VERSION_AUTOMATIC;

/* Version effective times, seconds since the unix epoch */

/* Show preferences, one per message and struct */
#define IEXEQUITIES_DEEPSNAP_SHOW_HEADERS_PREFERENCE_NAME "show.headers"
#define IEXEQUITIES_DEEPSNAP_SHOW_HEADERS_PREFERENCE_TITLE "Show Headers"
#define IEXEQUITIES_DEEPSNAP_SHOW_HEADERS_PREFERENCE_DESCRIPTION "Show Headers in the protocol tree"

#define IEXEQUITIES_DEEPSNAP_SHOW_APPLICATION_MESSAGES_PREFERENCE_NAME "show.applicationmessages"
#define IEXEQUITIES_DEEPSNAP_SHOW_APPLICATION_MESSAGES_PREFERENCE_TITLE "Show Application Messages"
#define IEXEQUITIES_DEEPSNAP_SHOW_APPLICATION_MESSAGES_PREFERENCE_DESCRIPTION "Show Application Messages in the protocol tree"

static bool iexequities_deepsnap_show_headers = true;
static bool iexequities_deepsnap_show_application_messages = true;

/* Show padding preference */
#define IEXEQUITIES_DEEPSNAP_SHOW_PADDING_PREFERENCE_NAME "show.padding"
#define IEXEQUITIES_DEEPSNAP_SHOW_PADDING_PREFERENCE_TITLE "Show Padding"
#define IEXEQUITIES_DEEPSNAP_SHOW_PADDING_PREFERENCE_DESCRIPTION "Show padding bytes in the protocol tree"

static bool iexequities_deepsnap_show_padding = false;

/* Decimal places shown, the wire precision by default */
#define IEXEQUITIES_DEEPSNAP_DECIMAL_PREFERENCE_NAME "decimal.places"
#define IEXEQUITIES_DEEPSNAP_DECIMAL_PREFERENCE_TITLE "Decimal places"
#define IEXEQUITIES_DEEPSNAP_DECIMAL_PREFERENCE_DESCRIPTION "Decimal places shown for scaled fields, the default is the full wire precision"

static unsigned iexequities_deepsnap_pref_decimal_places = 4;

/* Ports the feed arrives on, assigned per deployment */
#define IEXEQUITIES_DEEPSNAP_PORTS_PREFERENCE_NAME "ports"
#define IEXEQUITIES_DEEPSNAP_PORTS_PREFERENCE_TITLE "Ports"
#define IEXEQUITIES_DEEPSNAP_PORTS_PREFERENCE_DESCRIPTION "Ports this feed arrives on, set to the ports the exchange assigned this deployment"
#define IEXEQUITIES_DEEPSNAP_PORTS_PREFERENCE_DEFAULT "11379,33379"
#define IEXEQUITIES_DEEPSNAP_PORTS_PREFERENCE_MAXIMUM 65535

static range_t *iexequities_deepsnap_pref_ports;

/*
 * IexEquities Deep Methods
 */

/* Select the protocol version, this protocol has one */
static int
iexequities_deepsnap_version(uint64_t seconds _U_)
{
    return IEXEQUITIES_DEEPSNAP_VERSION_1_6;
}

/* Round the fraction to the preferred decimal places, half away from zero */
static void
iexequities_deepsnap_decimal_places(char *buf)
{
    char *point = strchr(buf, '.');

    if (point == NULL) {
        return;
    }

    unsigned places = iexequities_deepsnap_pref_decimal_places;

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
iexequities_deepsnap_format_decimal_4_64(char *buf, uint64_t raw)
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

    iexequities_deepsnap_decimal_places(buf);
}

/*
 * IexEquities Deep Fields
 */

/* Adjusted Poc Price */
#define IEXEQUITIES_DEEPSNAP_ADJUSTED_POC_PRICE_NAME        "Adjusted Poc Price"
#define IEXEQUITIES_DEEPSNAP_ADJUSTED_POC_PRICE_DESCRIPTION "Corporate action adjusted previous official closing price"
#define IEXEQUITIES_DEEPSNAP_ADJUSTED_POC_PRICE_FILTER      "iexequities.deepsnap.adjustedpocprice"
#define IEXEQUITIES_DEEPSNAP_ADJUSTED_POC_PRICE_TYPE        FT_INT64
#define IEXEQUITIES_DEEPSNAP_ADJUSTED_POC_PRICE_DISPLAY     BASE_CUSTOM
#define IEXEQUITIES_DEEPSNAP_ADJUSTED_POC_PRICE_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_ADJUSTED_POC_PRICE_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_ADJUSTED_POC_PRICE_SIZE        8

static unsigned
parse_iexequities_deepsnap_adjusted_poc_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_adjusted_poc_price, tvb, offset, IEXEQUITIES_DEEPSNAP_ADJUSTED_POC_PRICE_SIZE, IEXEQUITIES_DEEPSNAP_ADJUSTED_POC_PRICE_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_ADJUSTED_POC_PRICE_SIZE;
}

/* Auction Book Clearing Price */
#define IEXEQUITIES_DEEPSNAP_AUCTION_BOOK_CLEARING_PRICE_NAME        "Auction Book Clearing Price"
#define IEXEQUITIES_DEEPSNAP_AUCTION_BOOK_CLEARING_PRICE_DESCRIPTION "Clearing price using orders on the Auction Book"
#define IEXEQUITIES_DEEPSNAP_AUCTION_BOOK_CLEARING_PRICE_FILTER      "iexequities.deepsnap.auctionbookclearingprice"
#define IEXEQUITIES_DEEPSNAP_AUCTION_BOOK_CLEARING_PRICE_TYPE        FT_INT64
#define IEXEQUITIES_DEEPSNAP_AUCTION_BOOK_CLEARING_PRICE_DISPLAY     BASE_CUSTOM
#define IEXEQUITIES_DEEPSNAP_AUCTION_BOOK_CLEARING_PRICE_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_AUCTION_BOOK_CLEARING_PRICE_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_AUCTION_BOOK_CLEARING_PRICE_SIZE        8

static unsigned
parse_iexequities_deepsnap_auction_book_clearing_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_auction_book_clearing_price, tvb, offset, IEXEQUITIES_DEEPSNAP_AUCTION_BOOK_CLEARING_PRICE_SIZE, IEXEQUITIES_DEEPSNAP_AUCTION_BOOK_CLEARING_PRICE_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_AUCTION_BOOK_CLEARING_PRICE_SIZE;
}

/* Auction Type */
#define IEXEQUITIES_DEEPSNAP_AUCTION_TYPE_NAME        "Auction Type"
#define IEXEQUITIES_DEEPSNAP_AUCTION_TYPE_DESCRIPTION "Auction type identifier"
#define IEXEQUITIES_DEEPSNAP_AUCTION_TYPE_FILTER      "iexequities.deepsnap.auctiontype"
#define IEXEQUITIES_DEEPSNAP_AUCTION_TYPE_TYPE        FT_CHAR
#define IEXEQUITIES_DEEPSNAP_AUCTION_TYPE_DISPLAY     BASE_HEX
#define IEXEQUITIES_DEEPSNAP_AUCTION_TYPE_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_AUCTION_TYPE_ENCODING    ENC_ASCII
#define IEXEQUITIES_DEEPSNAP_AUCTION_TYPE_SIZE        1

static const value_string iexequities_deepsnap_auction_type_vals[] = {
    { 'O', "Opening Auction" },
    { 'C', "Closing Auction" },
    { 'I', "Ipo Auction" },
    { 'H', "Halt Auction" },
    { 'V', "Volatility Auction" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deepsnap_auction_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_auction_type, tvb, offset, IEXEQUITIES_DEEPSNAP_AUCTION_TYPE_SIZE, IEXEQUITIES_DEEPSNAP_AUCTION_TYPE_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_AUCTION_TYPE_SIZE;
}

/* Authentication Token */
#define IEXEQUITIES_DEEPSNAP_AUTHENTICATION_TOKEN_NAME        "Authentication Token"
#define IEXEQUITIES_DEEPSNAP_AUTHENTICATION_TOKEN_DESCRIPTION "Token supplied by Iex Market Ops, left justified and space padded on the right"
#define IEXEQUITIES_DEEPSNAP_AUTHENTICATION_TOKEN_FILTER      "iexequities.deepsnap.authenticationtoken"
#define IEXEQUITIES_DEEPSNAP_AUTHENTICATION_TOKEN_TYPE        FT_STRING
#define IEXEQUITIES_DEEPSNAP_AUTHENTICATION_TOKEN_DISPLAY     BASE_NONE
#define IEXEQUITIES_DEEPSNAP_AUTHENTICATION_TOKEN_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_AUTHENTICATION_TOKEN_ENCODING    ENC_ASCII
#define IEXEQUITIES_DEEPSNAP_AUTHENTICATION_TOKEN_SIZE        40

static unsigned
parse_iexequities_deepsnap_authentication_token(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    char *text = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, IEXEQUITIES_DEEPSNAP_AUTHENTICATION_TOKEN_SIZE, IEXEQUITIES_DEEPSNAP_AUTHENTICATION_TOKEN_ENCODING);

    /* The spaces filling the field out are no part of the value */
    text = g_strchomp(text);

    proto_tree_add_string(tree, hf_iexequities_deepsnap_authentication_token, tvb, offset, IEXEQUITIES_DEEPSNAP_AUTHENTICATION_TOKEN_SIZE, text);

    return offset + IEXEQUITIES_DEEPSNAP_AUTHENTICATION_TOKEN_SIZE;
}

/* Channel Id */
#define IEXEQUITIES_DEEPSNAP_CHANNEL_ID_NAME        "Channel Id"
#define IEXEQUITIES_DEEPSNAP_CHANNEL_ID_DESCRIPTION "Channel identifier from the Deep feed IexTp header"
#define IEXEQUITIES_DEEPSNAP_CHANNEL_ID_FILTER      "iexequities.deepsnap.channelid"
#define IEXEQUITIES_DEEPSNAP_CHANNEL_ID_TYPE        FT_UINT32
#define IEXEQUITIES_DEEPSNAP_CHANNEL_ID_DISPLAY     BASE_DEC
#define IEXEQUITIES_DEEPSNAP_CHANNEL_ID_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_CHANNEL_ID_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_CHANNEL_ID_SIZE        4

static unsigned
parse_iexequities_deepsnap_channel_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_channel_id, tvb, offset, IEXEQUITIES_DEEPSNAP_CHANNEL_ID_SIZE, IEXEQUITIES_DEEPSNAP_CHANNEL_ID_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_CHANNEL_ID_SIZE;
}

/* Collar Reference Price */
#define IEXEQUITIES_DEEPSNAP_COLLAR_REFERENCE_PRICE_NAME        "Collar Reference Price"
#define IEXEQUITIES_DEEPSNAP_COLLAR_REFERENCE_PRICE_DESCRIPTION "Reference priced used for the auction collar, if any"
#define IEXEQUITIES_DEEPSNAP_COLLAR_REFERENCE_PRICE_FILTER      "iexequities.deepsnap.collarreferenceprice"
#define IEXEQUITIES_DEEPSNAP_COLLAR_REFERENCE_PRICE_TYPE        FT_INT64
#define IEXEQUITIES_DEEPSNAP_COLLAR_REFERENCE_PRICE_DISPLAY     BASE_CUSTOM
#define IEXEQUITIES_DEEPSNAP_COLLAR_REFERENCE_PRICE_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_COLLAR_REFERENCE_PRICE_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_COLLAR_REFERENCE_PRICE_SIZE        8

static unsigned
parse_iexequities_deepsnap_collar_reference_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_collar_reference_price, tvb, offset, IEXEQUITIES_DEEPSNAP_COLLAR_REFERENCE_PRICE_SIZE, IEXEQUITIES_DEEPSNAP_COLLAR_REFERENCE_PRICE_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_COLLAR_REFERENCE_PRICE_SIZE;
}

/* Detail */
#define IEXEQUITIES_DEEPSNAP_DETAIL_NAME        "Detail"
#define IEXEQUITIES_DEEPSNAP_DETAIL_DESCRIPTION "Detail of the Reg. SHO short sale price test restriction status"
#define IEXEQUITIES_DEEPSNAP_DETAIL_FILTER      "iexequities.deepsnap.detail"
#define IEXEQUITIES_DEEPSNAP_DETAIL_TYPE        FT_CHAR
#define IEXEQUITIES_DEEPSNAP_DETAIL_DISPLAY     BASE_HEX
#define IEXEQUITIES_DEEPSNAP_DETAIL_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_DETAIL_ENCODING    ENC_ASCII
#define IEXEQUITIES_DEEPSNAP_DETAIL_SIZE        1

static const value_string iexequities_deepsnap_detail_vals[] = {
    { ' ', "No Price Test In Place" },
    { 'A', "Short Sale Price Test Restriction In Effect Due To An Intraday Price Drop In The Security" },
    { 'C', "Short Sale Price Test Restriction Remains In Effect From Prior Day" },
    { 'D', "Short Sale Price Test Restriction Deactivated" },
    { 'N', "Not Available" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deepsnap_detail(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_detail, tvb, offset, IEXEQUITIES_DEEPSNAP_DETAIL_SIZE, IEXEQUITIES_DEEPSNAP_DETAIL_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_DETAIL_SIZE;
}

/* Etp */
#define IEXEQUITIES_DEEPSNAP_ETP_NAME        "Etp"
#define IEXEQUITIES_DEEPSNAP_ETP_DESCRIPTION "Symbol is an ETP"
#define IEXEQUITIES_DEEPSNAP_ETP_FILTER      "iexequities.deepsnap.etp"
#define IEXEQUITIES_DEEPSNAP_ETP_TYPE        FT_BOOLEAN
#define IEXEQUITIES_DEEPSNAP_ETP_DISPLAY     8
#define IEXEQUITIES_DEEPSNAP_ETP_MASK        0x20

/* Event Flags */
#define IEXEQUITIES_DEEPSNAP_EVENT_FLAGS_NAME        "Event Flags"
#define IEXEQUITIES_DEEPSNAP_EVENT_FLAGS_DESCRIPTION "Identifies event processing by the System"
#define IEXEQUITIES_DEEPSNAP_EVENT_FLAGS_FILTER      "iexequities.deepsnap.eventflags"
#define IEXEQUITIES_DEEPSNAP_EVENT_FLAGS_TYPE        FT_UINT8
#define IEXEQUITIES_DEEPSNAP_EVENT_FLAGS_DISPLAY     BASE_DEC
#define IEXEQUITIES_DEEPSNAP_EVENT_FLAGS_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_EVENT_FLAGS_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_EVENT_FLAGS_SIZE        1

static const value_string iexequities_deepsnap_event_flags_vals[] = {
    { 0, "Order Book Is Processing An Event" },
    { 1, "Event Processing Complete" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deepsnap_event_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_event_flags, tvb, offset, IEXEQUITIES_DEEPSNAP_EVENT_FLAGS_SIZE, IEXEQUITIES_DEEPSNAP_EVENT_FLAGS_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_EVENT_FLAGS_SIZE;
}

/* Extended Hours */
#define IEXEQUITIES_DEEPSNAP_EXTENDED_HOURS_NAME        "Extended Hours"
#define IEXEQUITIES_DEEPSNAP_EXTENDED_HOURS_DESCRIPTION "Extended Hours Trade"
#define IEXEQUITIES_DEEPSNAP_EXTENDED_HOURS_FILTER      "iexequities.deepsnap.extendedhours"
#define IEXEQUITIES_DEEPSNAP_EXTENDED_HOURS_TYPE        FT_BOOLEAN
#define IEXEQUITIES_DEEPSNAP_EXTENDED_HOURS_DISPLAY     8
#define IEXEQUITIES_DEEPSNAP_EXTENDED_HOURS_MASK        0x40

/* Extension Number */
#define IEXEQUITIES_DEEPSNAP_EXTENSION_NUMBER_NAME        "Extension Number"
#define IEXEQUITIES_DEEPSNAP_EXTENSION_NUMBER_DESCRIPTION "Number of extensions an auction received"
#define IEXEQUITIES_DEEPSNAP_EXTENSION_NUMBER_FILTER      "iexequities.deepsnap.extensionnumber"
#define IEXEQUITIES_DEEPSNAP_EXTENSION_NUMBER_TYPE        FT_CHAR
#define IEXEQUITIES_DEEPSNAP_EXTENSION_NUMBER_DISPLAY     BASE_HEX
#define IEXEQUITIES_DEEPSNAP_EXTENSION_NUMBER_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_EXTENSION_NUMBER_ENCODING    ENC_ASCII
#define IEXEQUITIES_DEEPSNAP_EXTENSION_NUMBER_SIZE        1

static unsigned
parse_iexequities_deepsnap_extension_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_extension_number, tvb, offset, IEXEQUITIES_DEEPSNAP_EXTENSION_NUMBER_SIZE, IEXEQUITIES_DEEPSNAP_EXTENSION_NUMBER_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_EXTENSION_NUMBER_SIZE;
}

/* First Message Sequence Number */
#define IEXEQUITIES_DEEPSNAP_FIRST_MESSAGE_SEQUENCE_NUMBER_NAME        "First Message Sequence Number"
#define IEXEQUITIES_DEEPSNAP_FIRST_MESSAGE_SEQUENCE_NUMBER_DESCRIPTION "Sequence of the first message in the segment"
#define IEXEQUITIES_DEEPSNAP_FIRST_MESSAGE_SEQUENCE_NUMBER_FILTER      "iexequities.deepsnap.firstmessagesequencenumber"
#define IEXEQUITIES_DEEPSNAP_FIRST_MESSAGE_SEQUENCE_NUMBER_TYPE        FT_INT64
#define IEXEQUITIES_DEEPSNAP_FIRST_MESSAGE_SEQUENCE_NUMBER_DISPLAY     BASE_DEC
#define IEXEQUITIES_DEEPSNAP_FIRST_MESSAGE_SEQUENCE_NUMBER_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_FIRST_MESSAGE_SEQUENCE_NUMBER_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_FIRST_MESSAGE_SEQUENCE_NUMBER_SIZE        8

static unsigned
parse_iexequities_deepsnap_first_message_sequence_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_first_message_sequence_number, tvb, offset, IEXEQUITIES_DEEPSNAP_FIRST_MESSAGE_SEQUENCE_NUMBER_SIZE, IEXEQUITIES_DEEPSNAP_FIRST_MESSAGE_SEQUENCE_NUMBER_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_FIRST_MESSAGE_SEQUENCE_NUMBER_SIZE;
}

/* Iex Tp Message Block Length */
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_BLOCK_LENGTH_NAME        "Iex Tp Message Block Length"
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_BLOCK_LENGTH_DESCRIPTION "Length in bytes of the IexTp message block that follows this field: the IexTp Message Length field and the message"
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_BLOCK_LENGTH_FILTER      "iexequities.deepsnap.iextpmessageblocklength"
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_BLOCK_LENGTH_TYPE        FT_UINT16
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_BLOCK_LENGTH_DISPLAY     BASE_DEC
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_BLOCK_LENGTH_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_BLOCK_LENGTH_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_BLOCK_LENGTH_SIZE        2

static unsigned
parse_iexequities_deepsnap_iex_tp_message_block_length(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_iex_tp_message_block_length, tvb, offset, IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_BLOCK_LENGTH_SIZE, IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_BLOCK_LENGTH_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_BLOCK_LENGTH_SIZE;
}

/* Iex Tp Message Length */
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_LENGTH_NAME        "Iex Tp Message Length"
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_LENGTH_DESCRIPTION "Length of the wrapped Deep message in bytes not including this field"
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_LENGTH_FILTER      "iexequities.deepsnap.iextpmessagelength"
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_LENGTH_TYPE        FT_UINT16
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_LENGTH_DISPLAY     BASE_DEC
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_LENGTH_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_LENGTH_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_LENGTH_SIZE        2

static unsigned
parse_iexequities_deepsnap_iex_tp_message_length(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_iex_tp_message_length, tvb, offset, IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_LENGTH_SIZE, IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_LENGTH_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_LENGTH_SIZE;
}

/* Iex Tp Message Type values the dispatch switches on */
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_SYSTEM_EVENT                 'S'
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_SECURITY_DIRECTORY           'D'
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_TRADING_STATUS               'H'
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_RETAIL_LIQUIDITY_INDICATOR   'I'
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_OPERATIONAL_HALT_STATUS      'O'
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_SHORT_SALE_PRICE_TEST_STATUS 'P'
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_SECURITY_EVENT               'E'
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_PRICE_LEVEL_BUY_UPDATE       '8'
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_PRICE_LEVEL_SELL_UPDATE      '5'
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_TRADE_REPORT                 'T'
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_OFFICIAL_PRICE               'X'
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_TRADE_BREAK                  'B'
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_AUCTION_INFORMATION          'A'

/* Iex Tp Message Type */
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_NAME        "Iex Tp Message Type"
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_DESCRIPTION "Code identifying the wrapped Deep message type"
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_FILTER      "iexequities.deepsnap.iextpmessagetype"
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_TYPE        FT_CHAR
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_DISPLAY     BASE_HEX
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_ENCODING    ENC_ASCII
#define IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_SIZE        1

static const value_string iexequities_deepsnap_iex_tp_message_type_vals[] = {
    { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_SECURITY_DIRECTORY, "Security Directory Message" },
    { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_TRADING_STATUS, "Trading Status Message" },
    { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_RETAIL_LIQUIDITY_INDICATOR, "Retail Liquidity Indicator Message" },
    { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_OPERATIONAL_HALT_STATUS, "Operational Halt Status Message" },
    { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_SHORT_SALE_PRICE_TEST_STATUS, "Short Sale Price Test Status Message" },
    { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_SECURITY_EVENT, "Security Event Message" },
    { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_PRICE_LEVEL_BUY_UPDATE, "Price Level Buy Update Message" },
    { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_PRICE_LEVEL_SELL_UPDATE, "Price Level Sell Update Message" },
    { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_TRADE_REPORT, "Trade Report Message" },
    { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_OFFICIAL_PRICE, "Official Price Message" },
    { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_TRADE_BREAK, "Trade Break Message" },
    { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_AUCTION_INFORMATION, "Auction Information Message" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deepsnap_iex_tp_message_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_iex_tp_message_type, tvb, offset, IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_SIZE, IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_SIZE;
}

/* Imbalance Shares */
#define IEXEQUITIES_DEEPSNAP_IMBALANCE_SHARES_NAME        "Imbalance Shares"
#define IEXEQUITIES_DEEPSNAP_IMBALANCE_SHARES_DESCRIPTION "Number of unpaired shares at the Reference Price using orders on the Auction Book"
#define IEXEQUITIES_DEEPSNAP_IMBALANCE_SHARES_FILTER      "iexequities.deepsnap.imbalanceshares"
#define IEXEQUITIES_DEEPSNAP_IMBALANCE_SHARES_TYPE        FT_UINT32
#define IEXEQUITIES_DEEPSNAP_IMBALANCE_SHARES_DISPLAY     BASE_DEC
#define IEXEQUITIES_DEEPSNAP_IMBALANCE_SHARES_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_IMBALANCE_SHARES_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_IMBALANCE_SHARES_SIZE        4

static unsigned
parse_iexequities_deepsnap_imbalance_shares(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_imbalance_shares, tvb, offset, IEXEQUITIES_DEEPSNAP_IMBALANCE_SHARES_SIZE, IEXEQUITIES_DEEPSNAP_IMBALANCE_SHARES_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_IMBALANCE_SHARES_SIZE;
}

/* Imbalance Side */
#define IEXEQUITIES_DEEPSNAP_IMBALANCE_SIDE_NAME        "Imbalance Side"
#define IEXEQUITIES_DEEPSNAP_IMBALANCE_SIDE_DESCRIPTION "Side of the unpaired shares at the Reference Price using orders on the Auction Book"
#define IEXEQUITIES_DEEPSNAP_IMBALANCE_SIDE_FILTER      "iexequities.deepsnap.imbalanceside"
#define IEXEQUITIES_DEEPSNAP_IMBALANCE_SIDE_TYPE        FT_CHAR
#define IEXEQUITIES_DEEPSNAP_IMBALANCE_SIDE_DISPLAY     BASE_HEX
#define IEXEQUITIES_DEEPSNAP_IMBALANCE_SIDE_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_IMBALANCE_SIDE_ENCODING    ENC_ASCII
#define IEXEQUITIES_DEEPSNAP_IMBALANCE_SIDE_SIZE        1

static const value_string iexequities_deepsnap_imbalance_side_vals[] = {
    { 'B', "Buy" },
    { 'S', "Sell" },
    { 'N', "None" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deepsnap_imbalance_side(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_imbalance_side, tvb, offset, IEXEQUITIES_DEEPSNAP_IMBALANCE_SIDE_SIZE, IEXEQUITIES_DEEPSNAP_IMBALANCE_SIDE_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_IMBALANCE_SIDE_SIZE;
}

/* Indicative Clearing Price */
#define IEXEQUITIES_DEEPSNAP_INDICATIVE_CLEARING_PRICE_NAME        "Indicative Clearing Price"
#define IEXEQUITIES_DEEPSNAP_INDICATIVE_CLEARING_PRICE_DESCRIPTION "Clearing price using Eligible Auction Orders"
#define IEXEQUITIES_DEEPSNAP_INDICATIVE_CLEARING_PRICE_FILTER      "iexequities.deepsnap.indicativeclearingprice"
#define IEXEQUITIES_DEEPSNAP_INDICATIVE_CLEARING_PRICE_TYPE        FT_INT64
#define IEXEQUITIES_DEEPSNAP_INDICATIVE_CLEARING_PRICE_DISPLAY     BASE_CUSTOM
#define IEXEQUITIES_DEEPSNAP_INDICATIVE_CLEARING_PRICE_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_INDICATIVE_CLEARING_PRICE_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_INDICATIVE_CLEARING_PRICE_SIZE        8

static unsigned
parse_iexequities_deepsnap_indicative_clearing_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_indicative_clearing_price, tvb, offset, IEXEQUITIES_DEEPSNAP_INDICATIVE_CLEARING_PRICE_SIZE, IEXEQUITIES_DEEPSNAP_INDICATIVE_CLEARING_PRICE_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_INDICATIVE_CLEARING_PRICE_SIZE;
}

/* Intermarket Sweep */
#define IEXEQUITIES_DEEPSNAP_INTERMARKET_SWEEP_NAME        "Intermarket Sweep"
#define IEXEQUITIES_DEEPSNAP_INTERMARKET_SWEEP_DESCRIPTION "Intermarket Sweep Order"
#define IEXEQUITIES_DEEPSNAP_INTERMARKET_SWEEP_FILTER      "iexequities.deepsnap.intermarketsweep"
#define IEXEQUITIES_DEEPSNAP_INTERMARKET_SWEEP_TYPE        FT_BOOLEAN
#define IEXEQUITIES_DEEPSNAP_INTERMARKET_SWEEP_DISPLAY     8
#define IEXEQUITIES_DEEPSNAP_INTERMARKET_SWEEP_MASK        0x80

/* Lower Auction Collar */
#define IEXEQUITIES_DEEPSNAP_LOWER_AUCTION_COLLAR_NAME        "Lower Auction Collar"
#define IEXEQUITIES_DEEPSNAP_LOWER_AUCTION_COLLAR_DESCRIPTION "Lower threshold price of the auction collar, if any"
#define IEXEQUITIES_DEEPSNAP_LOWER_AUCTION_COLLAR_FILTER      "iexequities.deepsnap.lowerauctioncollar"
#define IEXEQUITIES_DEEPSNAP_LOWER_AUCTION_COLLAR_TYPE        FT_INT64
#define IEXEQUITIES_DEEPSNAP_LOWER_AUCTION_COLLAR_DISPLAY     BASE_CUSTOM
#define IEXEQUITIES_DEEPSNAP_LOWER_AUCTION_COLLAR_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_LOWER_AUCTION_COLLAR_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_LOWER_AUCTION_COLLAR_SIZE        8

static unsigned
parse_iexequities_deepsnap_lower_auction_collar(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_lower_auction_collar, tvb, offset, IEXEQUITIES_DEEPSNAP_LOWER_AUCTION_COLLAR_SIZE, IEXEQUITIES_DEEPSNAP_LOWER_AUCTION_COLLAR_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_LOWER_AUCTION_COLLAR_SIZE;
}

/* Luld Tier */
#define IEXEQUITIES_DEEPSNAP_LULD_TIER_NAME        "Luld Tier"
#define IEXEQUITIES_DEEPSNAP_LULD_TIER_DESCRIPTION "Indicates which Limit Up-Limit Down price band calculation parameter is to be used"
#define IEXEQUITIES_DEEPSNAP_LULD_TIER_FILTER      "iexequities.deepsnap.luldtier"
#define IEXEQUITIES_DEEPSNAP_LULD_TIER_TYPE        FT_UINT8
#define IEXEQUITIES_DEEPSNAP_LULD_TIER_DISPLAY     BASE_DEC
#define IEXEQUITIES_DEEPSNAP_LULD_TIER_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_LULD_TIER_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_LULD_TIER_SIZE        1

static const value_string iexequities_deepsnap_luld_tier_vals[] = {
    { 0, "Not Applicable" },
    { 1, "Tier 1 Nms Stock" },
    { 2, "Tier 2 Nms Stock" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deepsnap_luld_tier(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_luld_tier, tvb, offset, IEXEQUITIES_DEEPSNAP_LULD_TIER_SIZE, IEXEQUITIES_DEEPSNAP_LULD_TIER_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_LULD_TIER_SIZE;
}

/* Message Count */
#define IEXEQUITIES_DEEPSNAP_MESSAGE_COUNT_NAME        "Message Count"
#define IEXEQUITIES_DEEPSNAP_MESSAGE_COUNT_DESCRIPTION "Number of messages in the payload"
#define IEXEQUITIES_DEEPSNAP_MESSAGE_COUNT_FILTER      "iexequities.deepsnap.messagecount"
#define IEXEQUITIES_DEEPSNAP_MESSAGE_COUNT_TYPE        FT_UINT16
#define IEXEQUITIES_DEEPSNAP_MESSAGE_COUNT_DISPLAY     BASE_DEC
#define IEXEQUITIES_DEEPSNAP_MESSAGE_COUNT_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_MESSAGE_COUNT_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_MESSAGE_COUNT_SIZE        2

static unsigned
parse_iexequities_deepsnap_message_count(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_message_count, tvb, offset, IEXEQUITIES_DEEPSNAP_MESSAGE_COUNT_SIZE, IEXEQUITIES_DEEPSNAP_MESSAGE_COUNT_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_MESSAGE_COUNT_SIZE;
}

/* Message Length */
#define IEXEQUITIES_DEEPSNAP_MESSAGE_LENGTH_NAME        "Message Length"
#define IEXEQUITIES_DEEPSNAP_MESSAGE_LENGTH_DESCRIPTION "Length of message in bytes not including this field"
#define IEXEQUITIES_DEEPSNAP_MESSAGE_LENGTH_FILTER      "iexequities.deepsnap.messagelength"
#define IEXEQUITIES_DEEPSNAP_MESSAGE_LENGTH_TYPE        FT_UINT16
#define IEXEQUITIES_DEEPSNAP_MESSAGE_LENGTH_DISPLAY     BASE_DEC
#define IEXEQUITIES_DEEPSNAP_MESSAGE_LENGTH_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_MESSAGE_LENGTH_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_MESSAGE_LENGTH_SIZE        2

static unsigned
parse_iexequities_deepsnap_message_length(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_message_length, tvb, offset, IEXEQUITIES_DEEPSNAP_MESSAGE_LENGTH_SIZE, IEXEQUITIES_DEEPSNAP_MESSAGE_LENGTH_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_MESSAGE_LENGTH_SIZE;
}

/* Message Protocol Id */
#define IEXEQUITIES_DEEPSNAP_MESSAGE_PROTOCOL_ID_NAME        "Message Protocol Id"
#define IEXEQUITIES_DEEPSNAP_MESSAGE_PROTOCOL_ID_DESCRIPTION "Unique identifier of the higher layer protocol"
#define IEXEQUITIES_DEEPSNAP_MESSAGE_PROTOCOL_ID_FILTER      "iexequities.deepsnap.messageprotocolid"
#define IEXEQUITIES_DEEPSNAP_MESSAGE_PROTOCOL_ID_TYPE        FT_UINT16
#define IEXEQUITIES_DEEPSNAP_MESSAGE_PROTOCOL_ID_DISPLAY     BASE_DEC
#define IEXEQUITIES_DEEPSNAP_MESSAGE_PROTOCOL_ID_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_MESSAGE_PROTOCOL_ID_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_MESSAGE_PROTOCOL_ID_SIZE        2

static unsigned
parse_iexequities_deepsnap_message_protocol_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_message_protocol_id, tvb, offset, IEXEQUITIES_DEEPSNAP_MESSAGE_PROTOCOL_ID_SIZE, IEXEQUITIES_DEEPSNAP_MESSAGE_PROTOCOL_ID_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_MESSAGE_PROTOCOL_ID_SIZE;
}

/* Message Type values the dispatch switches on */
#define IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_SNAPSHOT_REQUEST 'r'
#define IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_ERROR_RESPONSE   'e'
#define IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_SNAPSHOT_START   's'
#define IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_SNAPSHOT_DATA    'd'
#define IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_SNAPSHOT_END     'x'

/* Message Type */
#define IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_NAME        "Message Type"
#define IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_DESCRIPTION "Code identifying this message type"
#define IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_FILTER      "iexequities.deepsnap.messagetype"
#define IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_TYPE        FT_CHAR
#define IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_DISPLAY     BASE_HEX
#define IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_ENCODING    ENC_ASCII
#define IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_SIZE        1

static const value_string iexequities_deepsnap_message_type_vals[] = {
    { IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_SNAPSHOT_REQUEST, "Snapshot Request Message" },
    { IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_ERROR_RESPONSE, "Error Response Message" },
    { IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_SNAPSHOT_START, "Snapshot Start Message" },
    { IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_SNAPSHOT_DATA, "Snapshot Data Message" },
    { IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_SNAPSHOT_END, "Snapshot End Message" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deepsnap_message_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_message_type, tvb, offset, IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_SIZE, IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_SIZE;
}

/* Minimum Sequence Number */
#define IEXEQUITIES_DEEPSNAP_MINIMUM_SEQUENCE_NUMBER_NAME        "Minimum Sequence Number"
#define IEXEQUITIES_DEEPSNAP_MINIMUM_SEQUENCE_NUMBER_DESCRIPTION "Minimum sequence number useable by the client, zero returns the latest snapshot available"
#define IEXEQUITIES_DEEPSNAP_MINIMUM_SEQUENCE_NUMBER_FILTER      "iexequities.deepsnap.minimumsequencenumber"
#define IEXEQUITIES_DEEPSNAP_MINIMUM_SEQUENCE_NUMBER_TYPE        FT_INT64
#define IEXEQUITIES_DEEPSNAP_MINIMUM_SEQUENCE_NUMBER_DISPLAY     BASE_DEC
#define IEXEQUITIES_DEEPSNAP_MINIMUM_SEQUENCE_NUMBER_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_MINIMUM_SEQUENCE_NUMBER_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_MINIMUM_SEQUENCE_NUMBER_SIZE        8

static unsigned
parse_iexequities_deepsnap_minimum_sequence_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_minimum_sequence_number, tvb, offset, IEXEQUITIES_DEEPSNAP_MINIMUM_SEQUENCE_NUMBER_SIZE, IEXEQUITIES_DEEPSNAP_MINIMUM_SEQUENCE_NUMBER_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_MINIMUM_SEQUENCE_NUMBER_SIZE;
}

/* Odd Lot */
#define IEXEQUITIES_DEEPSNAP_ODD_LOT_NAME    "Odd Lot"
#define IEXEQUITIES_DEEPSNAP_ODD_LOT_FILTER  "iexequities.deepsnap.oddlot"
#define IEXEQUITIES_DEEPSNAP_ODD_LOT_TYPE    FT_BOOLEAN
#define IEXEQUITIES_DEEPSNAP_ODD_LOT_DISPLAY 8
#define IEXEQUITIES_DEEPSNAP_ODD_LOT_MASK    0x20

/* Official Price */
#define IEXEQUITIES_DEEPSNAP_OFFICIAL_PRICE_NAME        "Official Price"
#define IEXEQUITIES_DEEPSNAP_OFFICIAL_PRICE_DESCRIPTION "Official opening or closing price, as specified"
#define IEXEQUITIES_DEEPSNAP_OFFICIAL_PRICE_FILTER      "iexequities.deepsnap.officialprice"
#define IEXEQUITIES_DEEPSNAP_OFFICIAL_PRICE_TYPE        FT_INT64
#define IEXEQUITIES_DEEPSNAP_OFFICIAL_PRICE_DISPLAY     BASE_CUSTOM
#define IEXEQUITIES_DEEPSNAP_OFFICIAL_PRICE_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_OFFICIAL_PRICE_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_OFFICIAL_PRICE_SIZE        8

static unsigned
parse_iexequities_deepsnap_official_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_official_price, tvb, offset, IEXEQUITIES_DEEPSNAP_OFFICIAL_PRICE_SIZE, IEXEQUITIES_DEEPSNAP_OFFICIAL_PRICE_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_OFFICIAL_PRICE_SIZE;
}

/* Operational Halt Status */
#define IEXEQUITIES_DEEPSNAP_OPERATIONAL_HALT_STATUS_NAME        "Operational Halt Status"
#define IEXEQUITIES_DEEPSNAP_OPERATIONAL_HALT_STATUS_DESCRIPTION "Operational halt status identifier"
#define IEXEQUITIES_DEEPSNAP_OPERATIONAL_HALT_STATUS_FILTER      "iexequities.deepsnap.operationalhaltstatus"
#define IEXEQUITIES_DEEPSNAP_OPERATIONAL_HALT_STATUS_TYPE        FT_CHAR
#define IEXEQUITIES_DEEPSNAP_OPERATIONAL_HALT_STATUS_DISPLAY     BASE_HEX
#define IEXEQUITIES_DEEPSNAP_OPERATIONAL_HALT_STATUS_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_OPERATIONAL_HALT_STATUS_ENCODING    ENC_ASCII
#define IEXEQUITIES_DEEPSNAP_OPERATIONAL_HALT_STATUS_SIZE        1

static const value_string iexequities_deepsnap_operational_halt_status_vals[] = {
    { 'O', "Iex Specific Operational Trading Halt" },
    { 'N', "Not Operationally Halted On Iex" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deepsnap_operational_halt_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_operational_halt_status, tvb, offset, IEXEQUITIES_DEEPSNAP_OPERATIONAL_HALT_STATUS_SIZE, IEXEQUITIES_DEEPSNAP_OPERATIONAL_HALT_STATUS_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_OPERATIONAL_HALT_STATUS_SIZE;
}

/* Paired Shares */
#define IEXEQUITIES_DEEPSNAP_PAIRED_SHARES_NAME        "Paired Shares"
#define IEXEQUITIES_DEEPSNAP_PAIRED_SHARES_DESCRIPTION "Number of shares paired at the Reference Price using orders on the Auction Book"
#define IEXEQUITIES_DEEPSNAP_PAIRED_SHARES_FILTER      "iexequities.deepsnap.pairedshares"
#define IEXEQUITIES_DEEPSNAP_PAIRED_SHARES_TYPE        FT_UINT32
#define IEXEQUITIES_DEEPSNAP_PAIRED_SHARES_DISPLAY     BASE_DEC
#define IEXEQUITIES_DEEPSNAP_PAIRED_SHARES_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_PAIRED_SHARES_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_PAIRED_SHARES_SIZE        4

static unsigned
parse_iexequities_deepsnap_paired_shares(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_paired_shares, tvb, offset, IEXEQUITIES_DEEPSNAP_PAIRED_SHARES_SIZE, IEXEQUITIES_DEEPSNAP_PAIRED_SHARES_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_PAIRED_SHARES_SIZE;
}

/* Payload Length */
#define IEXEQUITIES_DEEPSNAP_PAYLOAD_LENGTH_NAME        "Payload Length"
#define IEXEQUITIES_DEEPSNAP_PAYLOAD_LENGTH_DESCRIPTION "Byte length of the payload"
#define IEXEQUITIES_DEEPSNAP_PAYLOAD_LENGTH_FILTER      "iexequities.deepsnap.payloadlength"
#define IEXEQUITIES_DEEPSNAP_PAYLOAD_LENGTH_TYPE        FT_UINT16
#define IEXEQUITIES_DEEPSNAP_PAYLOAD_LENGTH_DISPLAY     BASE_DEC
#define IEXEQUITIES_DEEPSNAP_PAYLOAD_LENGTH_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_PAYLOAD_LENGTH_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_PAYLOAD_LENGTH_SIZE        2

static unsigned
parse_iexequities_deepsnap_payload_length(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_payload_length, tvb, offset, IEXEQUITIES_DEEPSNAP_PAYLOAD_LENGTH_SIZE, IEXEQUITIES_DEEPSNAP_PAYLOAD_LENGTH_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_PAYLOAD_LENGTH_SIZE;
}

/* Price */
#define IEXEQUITIES_DEEPSNAP_PRICE_NAME        "Price"
#define IEXEQUITIES_DEEPSNAP_PRICE_DESCRIPTION "Price level to add/update in the IEX Order Book"
#define IEXEQUITIES_DEEPSNAP_PRICE_FILTER      "iexequities.deepsnap.price"
#define IEXEQUITIES_DEEPSNAP_PRICE_TYPE        FT_INT64
#define IEXEQUITIES_DEEPSNAP_PRICE_DISPLAY     BASE_CUSTOM
#define IEXEQUITIES_DEEPSNAP_PRICE_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_PRICE_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_PRICE_SIZE        8

static unsigned
parse_iexequities_deepsnap_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_price, tvb, offset, IEXEQUITIES_DEEPSNAP_PRICE_SIZE, IEXEQUITIES_DEEPSNAP_PRICE_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_PRICE_SIZE;
}

/* Price Type */
#define IEXEQUITIES_DEEPSNAP_PRICE_TYPE_NAME        "Price Type"
#define IEXEQUITIES_DEEPSNAP_PRICE_TYPE_DESCRIPTION "Price type identifier"
#define IEXEQUITIES_DEEPSNAP_PRICE_TYPE_FILTER      "iexequities.deepsnap.pricetype"
#define IEXEQUITIES_DEEPSNAP_PRICE_TYPE_TYPE        FT_CHAR
#define IEXEQUITIES_DEEPSNAP_PRICE_TYPE_DISPLAY     BASE_HEX
#define IEXEQUITIES_DEEPSNAP_PRICE_TYPE_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_PRICE_TYPE_ENCODING    ENC_ASCII
#define IEXEQUITIES_DEEPSNAP_PRICE_TYPE_SIZE        1

static const value_string iexequities_deepsnap_price_type_vals[] = {
    { 'Q', "Iex Official Opening Price" },
    { 'M', "Iex Official Closing Price" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deepsnap_price_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_price_type, tvb, offset, IEXEQUITIES_DEEPSNAP_PRICE_TYPE_SIZE, IEXEQUITIES_DEEPSNAP_PRICE_TYPE_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_PRICE_TYPE_SIZE;
}

/* Reason */
#define IEXEQUITIES_DEEPSNAP_REASON_NAME        "Reason"
#define IEXEQUITIES_DEEPSNAP_REASON_DESCRIPTION "Reason for the trading status change"
#define IEXEQUITIES_DEEPSNAP_REASON_FILTER      "iexequities.deepsnap.reason"
#define IEXEQUITIES_DEEPSNAP_REASON_TYPE        FT_STRING
#define IEXEQUITIES_DEEPSNAP_REASON_DISPLAY     BASE_NONE
#define IEXEQUITIES_DEEPSNAP_REASON_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_REASON_ENCODING    ENC_ASCII
#define IEXEQUITIES_DEEPSNAP_REASON_SIZE        4

static unsigned
parse_iexequities_deepsnap_reason(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    char *text = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, IEXEQUITIES_DEEPSNAP_REASON_SIZE, IEXEQUITIES_DEEPSNAP_REASON_ENCODING);

    /* The spaces filling the field out are no part of the value */
    text = g_strchomp(text);

    proto_tree_add_string(tree, hf_iexequities_deepsnap_reason, tvb, offset, IEXEQUITIES_DEEPSNAP_REASON_SIZE, text);

    return offset + IEXEQUITIES_DEEPSNAP_REASON_SIZE;
}

/* Reference Price */
#define IEXEQUITIES_DEEPSNAP_REFERENCE_PRICE_NAME        "Reference Price"
#define IEXEQUITIES_DEEPSNAP_REFERENCE_PRICE_DESCRIPTION "Clearing price at or within the Reference Price Range using orders on the Auction Book"
#define IEXEQUITIES_DEEPSNAP_REFERENCE_PRICE_FILTER      "iexequities.deepsnap.referenceprice"
#define IEXEQUITIES_DEEPSNAP_REFERENCE_PRICE_TYPE        FT_INT64
#define IEXEQUITIES_DEEPSNAP_REFERENCE_PRICE_DISPLAY     BASE_CUSTOM
#define IEXEQUITIES_DEEPSNAP_REFERENCE_PRICE_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_REFERENCE_PRICE_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_REFERENCE_PRICE_SIZE        8

static unsigned
parse_iexequities_deepsnap_reference_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_reference_price, tvb, offset, IEXEQUITIES_DEEPSNAP_REFERENCE_PRICE_SIZE, IEXEQUITIES_DEEPSNAP_REFERENCE_PRICE_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_REFERENCE_PRICE_SIZE;
}

/* Reject Reason Code */
#define IEXEQUITIES_DEEPSNAP_REJECT_REASON_CODE_NAME        "Reject Reason Code"
#define IEXEQUITIES_DEEPSNAP_REJECT_REASON_CODE_DESCRIPTION "Reason the Snapshot Request was rejected"
#define IEXEQUITIES_DEEPSNAP_REJECT_REASON_CODE_FILTER      "iexequities.deepsnap.rejectreasoncode"
#define IEXEQUITIES_DEEPSNAP_REJECT_REASON_CODE_TYPE        FT_CHAR
#define IEXEQUITIES_DEEPSNAP_REJECT_REASON_CODE_DISPLAY     BASE_HEX
#define IEXEQUITIES_DEEPSNAP_REJECT_REASON_CODE_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_REJECT_REASON_CODE_ENCODING    ENC_ASCII
#define IEXEQUITIES_DEEPSNAP_REJECT_REASON_CODE_SIZE        1

static const value_string iexequities_deepsnap_reject_reason_code_vals[] = {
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
parse_iexequities_deepsnap_reject_reason_code(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_reject_reason_code, tvb, offset, IEXEQUITIES_DEEPSNAP_REJECT_REASON_CODE_SIZE, IEXEQUITIES_DEEPSNAP_REJECT_REASON_CODE_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_REJECT_REASON_CODE_SIZE;
}

/* Reserved */
#define IEXEQUITIES_DEEPSNAP_RESERVED_NAME        "Reserved"
#define IEXEQUITIES_DEEPSNAP_RESERVED_DESCRIPTION "Reserved byte"
#define IEXEQUITIES_DEEPSNAP_RESERVED_FILTER      "iexequities.deepsnap.reserved"
#define IEXEQUITIES_DEEPSNAP_RESERVED_TYPE        FT_BYTES
#define IEXEQUITIES_DEEPSNAP_RESERVED_DISPLAY     BASE_NONE
#define IEXEQUITIES_DEEPSNAP_RESERVED_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_RESERVED_ENCODING    ENC_NA
#define IEXEQUITIES_DEEPSNAP_RESERVED_SIZE        1

/* Retail Liquidity Indicator */
#define IEXEQUITIES_DEEPSNAP_RETAIL_LIQUIDITY_INDICATOR_NAME        "Retail Liquidity Indicator"
#define IEXEQUITIES_DEEPSNAP_RETAIL_LIQUIDITY_INDICATOR_DESCRIPTION "Retail Liquidity Indicator identifier"
#define IEXEQUITIES_DEEPSNAP_RETAIL_LIQUIDITY_INDICATOR_FILTER      "iexequities.deepsnap.retailliquidityindicator"
#define IEXEQUITIES_DEEPSNAP_RETAIL_LIQUIDITY_INDICATOR_TYPE        FT_CHAR
#define IEXEQUITIES_DEEPSNAP_RETAIL_LIQUIDITY_INDICATOR_DISPLAY     BASE_HEX
#define IEXEQUITIES_DEEPSNAP_RETAIL_LIQUIDITY_INDICATOR_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_RETAIL_LIQUIDITY_INDICATOR_ENCODING    ENC_ASCII
#define IEXEQUITIES_DEEPSNAP_RETAIL_LIQUIDITY_INDICATOR_SIZE        1

static const value_string iexequities_deepsnap_retail_liquidity_indicator_vals[] = {
    { ' ', "Not Applicable" },
    { 'A', "Buy Interest" },
    { 'B', "Sell Interest" },
    { 'C', "Buy And Sell Interest" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deepsnap_retail_liquidity_indicator(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_retail_liquidity_indicator, tvb, offset, IEXEQUITIES_DEEPSNAP_RETAIL_LIQUIDITY_INDICATOR_SIZE, IEXEQUITIES_DEEPSNAP_RETAIL_LIQUIDITY_INDICATOR_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_RETAIL_LIQUIDITY_INDICATOR_SIZE;
}

/* Round Lot Size */
#define IEXEQUITIES_DEEPSNAP_ROUND_LOT_SIZE_NAME        "Round Lot Size"
#define IEXEQUITIES_DEEPSNAP_ROUND_LOT_SIZE_DESCRIPTION "Number of shares that represent a round lot"
#define IEXEQUITIES_DEEPSNAP_ROUND_LOT_SIZE_FILTER      "iexequities.deepsnap.roundlotsize"
#define IEXEQUITIES_DEEPSNAP_ROUND_LOT_SIZE_TYPE        FT_UINT32
#define IEXEQUITIES_DEEPSNAP_ROUND_LOT_SIZE_DISPLAY     BASE_DEC
#define IEXEQUITIES_DEEPSNAP_ROUND_LOT_SIZE_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_ROUND_LOT_SIZE_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_ROUND_LOT_SIZE_SIZE        4

static unsigned
parse_iexequities_deepsnap_round_lot_size(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_round_lot_size, tvb, offset, IEXEQUITIES_DEEPSNAP_ROUND_LOT_SIZE_SIZE, IEXEQUITIES_DEEPSNAP_ROUND_LOT_SIZE_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_ROUND_LOT_SIZE_SIZE;
}

/* Scheduled Auction Time */
#define IEXEQUITIES_DEEPSNAP_SCHEDULED_AUCTION_TIME_NAME        "Scheduled Auction Time"
#define IEXEQUITIES_DEEPSNAP_SCHEDULED_AUCTION_TIME_DESCRIPTION "Projected time of the auction match"
#define IEXEQUITIES_DEEPSNAP_SCHEDULED_AUCTION_TIME_FILTER      "iexequities.deepsnap.scheduledauctiontime"
#define IEXEQUITIES_DEEPSNAP_SCHEDULED_AUCTION_TIME_TYPE        FT_ABSOLUTE_TIME
#define IEXEQUITIES_DEEPSNAP_SCHEDULED_AUCTION_TIME_DISPLAY     ABSOLUTE_TIME_UTC
#define IEXEQUITIES_DEEPSNAP_SCHEDULED_AUCTION_TIME_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_SCHEDULED_AUCTION_TIME_ENCODING    ENC_TIME_SECS | ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_SCHEDULED_AUCTION_TIME_SIZE        4

static unsigned
parse_iexequities_deepsnap_scheduled_auction_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_scheduled_auction_time, tvb, offset, IEXEQUITIES_DEEPSNAP_SCHEDULED_AUCTION_TIME_SIZE, IEXEQUITIES_DEEPSNAP_SCHEDULED_AUCTION_TIME_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_SCHEDULED_AUCTION_TIME_SIZE;
}

/* Security Event */
#define IEXEQUITIES_DEEPSNAP_SECURITY_EVENT_NAME        "Security Event"
#define IEXEQUITIES_DEEPSNAP_SECURITY_EVENT_DESCRIPTION "Security event identifier"
#define IEXEQUITIES_DEEPSNAP_SECURITY_EVENT_FILTER      "iexequities.deepsnap.securityevent"
#define IEXEQUITIES_DEEPSNAP_SECURITY_EVENT_TYPE        FT_CHAR
#define IEXEQUITIES_DEEPSNAP_SECURITY_EVENT_DISPLAY     BASE_HEX
#define IEXEQUITIES_DEEPSNAP_SECURITY_EVENT_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_SECURITY_EVENT_ENCODING    ENC_ASCII
#define IEXEQUITIES_DEEPSNAP_SECURITY_EVENT_SIZE        1

static const value_string iexequities_deepsnap_security_event_vals[] = {
    { 'O', "Opening Process Complete" },
    { 'C', "Closing Process Complete" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deepsnap_security_event(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_security_event, tvb, offset, IEXEQUITIES_DEEPSNAP_SECURITY_EVENT_SIZE, IEXEQUITIES_DEEPSNAP_SECURITY_EVENT_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_SECURITY_EVENT_SIZE;
}

/* Send Time */
#define IEXEQUITIES_DEEPSNAP_SEND_TIME_NAME        "Send Time"
#define IEXEQUITIES_DEEPSNAP_SEND_TIME_DESCRIPTION "Send time of segment"
#define IEXEQUITIES_DEEPSNAP_SEND_TIME_FILTER      "iexequities.deepsnap.sendtime"
#define IEXEQUITIES_DEEPSNAP_SEND_TIME_TYPE        FT_ABSOLUTE_TIME
#define IEXEQUITIES_DEEPSNAP_SEND_TIME_DISPLAY     ABSOLUTE_TIME_UTC
#define IEXEQUITIES_DEEPSNAP_SEND_TIME_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_SEND_TIME_ENCODING    ENC_TIME_NSECS | ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_SEND_TIME_SIZE        8

static unsigned
parse_iexequities_deepsnap_send_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_send_time, tvb, offset, IEXEQUITIES_DEEPSNAP_SEND_TIME_SIZE, IEXEQUITIES_DEEPSNAP_SEND_TIME_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_SEND_TIME_SIZE;
}

/* Session Id */
#define IEXEQUITIES_DEEPSNAP_SESSION_ID_NAME        "Session Id"
#define IEXEQUITIES_DEEPSNAP_SESSION_ID_DESCRIPTION "Session identifier from the Deep feed IexTp header"
#define IEXEQUITIES_DEEPSNAP_SESSION_ID_FILTER      "iexequities.deepsnap.sessionid"
#define IEXEQUITIES_DEEPSNAP_SESSION_ID_TYPE        FT_UINT32
#define IEXEQUITIES_DEEPSNAP_SESSION_ID_DISPLAY     BASE_DEC
#define IEXEQUITIES_DEEPSNAP_SESSION_ID_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_SESSION_ID_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_SESSION_ID_SIZE        4

static unsigned
parse_iexequities_deepsnap_session_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_session_id, tvb, offset, IEXEQUITIES_DEEPSNAP_SESSION_ID_SIZE, IEXEQUITIES_DEEPSNAP_SESSION_ID_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_SESSION_ID_SIZE;
}

/* Short Sale Price Test Status */
#define IEXEQUITIES_DEEPSNAP_SHORT_SALE_PRICE_TEST_STATUS_NAME        "Short Sale Price Test Status"
#define IEXEQUITIES_DEEPSNAP_SHORT_SALE_PRICE_TEST_STATUS_DESCRIPTION "Reg. SHO short sale price test restriction status"
#define IEXEQUITIES_DEEPSNAP_SHORT_SALE_PRICE_TEST_STATUS_FILTER      "iexequities.deepsnap.shortsalepriceteststatus"
#define IEXEQUITIES_DEEPSNAP_SHORT_SALE_PRICE_TEST_STATUS_TYPE        FT_UINT8
#define IEXEQUITIES_DEEPSNAP_SHORT_SALE_PRICE_TEST_STATUS_DISPLAY     BASE_DEC
#define IEXEQUITIES_DEEPSNAP_SHORT_SALE_PRICE_TEST_STATUS_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_SHORT_SALE_PRICE_TEST_STATUS_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_SHORT_SALE_PRICE_TEST_STATUS_SIZE        1

static const value_string iexequities_deepsnap_short_sale_price_test_status_vals[] = {
    { 0, "Not In Effect" },
    { 1, "In Effect" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deepsnap_short_sale_price_test_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_short_sale_price_test_status, tvb, offset, IEXEQUITIES_DEEPSNAP_SHORT_SALE_PRICE_TEST_STATUS_SIZE, IEXEQUITIES_DEEPSNAP_SHORT_SALE_PRICE_TEST_STATUS_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_SHORT_SALE_PRICE_TEST_STATUS_SIZE;
}

/* Single Price Cross Trade */
#define IEXEQUITIES_DEEPSNAP_SINGLE_PRICE_CROSS_TRADE_NAME        "Single Price Cross Trade"
#define IEXEQUITIES_DEEPSNAP_SINGLE_PRICE_CROSS_TRADE_DESCRIPTION "Trade resulting from a single-price cross"
#define IEXEQUITIES_DEEPSNAP_SINGLE_PRICE_CROSS_TRADE_FILTER      "iexequities.deepsnap.singlepricecrosstrade"
#define IEXEQUITIES_DEEPSNAP_SINGLE_PRICE_CROSS_TRADE_TYPE        FT_BOOLEAN
#define IEXEQUITIES_DEEPSNAP_SINGLE_PRICE_CROSS_TRADE_DISPLAY     8
#define IEXEQUITIES_DEEPSNAP_SINGLE_PRICE_CROSS_TRADE_MASK        0x08

/* Size */
#define IEXEQUITIES_DEEPSNAP_SIZE_NAME        "Size"
#define IEXEQUITIES_DEEPSNAP_SIZE_DESCRIPTION "Aggregate quoted size"
#define IEXEQUITIES_DEEPSNAP_SIZE_FILTER      "iexequities.deepsnap.size"
#define IEXEQUITIES_DEEPSNAP_SIZE_TYPE        FT_UINT32
#define IEXEQUITIES_DEEPSNAP_SIZE_DISPLAY     BASE_DEC
#define IEXEQUITIES_DEEPSNAP_SIZE_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_SIZE_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_SIZE_SIZE        4

static unsigned
parse_iexequities_deepsnap_size(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_size, tvb, offset, IEXEQUITIES_DEEPSNAP_SIZE_SIZE, IEXEQUITIES_DEEPSNAP_SIZE_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_SIZE_SIZE;
}

/* Snapshot Length */
#define IEXEQUITIES_DEEPSNAP_SNAPSHOT_LENGTH_NAME        "Snapshot Length"
#define IEXEQUITIES_DEEPSNAP_SNAPSHOT_LENGTH_DESCRIPTION "Length in bytes of the complete Snapshot Response including the Snapshot Start message, all Snapshot Data messages, and the Snapshot End message"
#define IEXEQUITIES_DEEPSNAP_SNAPSHOT_LENGTH_FILTER      "iexequities.deepsnap.snapshotlength"
#define IEXEQUITIES_DEEPSNAP_SNAPSHOT_LENGTH_TYPE        FT_INT64
#define IEXEQUITIES_DEEPSNAP_SNAPSHOT_LENGTH_DISPLAY     BASE_DEC
#define IEXEQUITIES_DEEPSNAP_SNAPSHOT_LENGTH_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_SNAPSHOT_LENGTH_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_SNAPSHOT_LENGTH_SIZE        8

static unsigned
parse_iexequities_deepsnap_snapshot_length(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_snapshot_length, tvb, offset, IEXEQUITIES_DEEPSNAP_SNAPSHOT_LENGTH_SIZE, IEXEQUITIES_DEEPSNAP_SNAPSHOT_LENGTH_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_SNAPSHOT_LENGTH_SIZE;
}

/* Snapshot Sequence Number */
#define IEXEQUITIES_DEEPSNAP_SNAPSHOT_SEQUENCE_NUMBER_NAME        "Snapshot Sequence Number"
#define IEXEQUITIES_DEEPSNAP_SNAPSHOT_SEQUENCE_NUMBER_DESCRIPTION "Sequence at which the snapshot was created"
#define IEXEQUITIES_DEEPSNAP_SNAPSHOT_SEQUENCE_NUMBER_FILTER      "iexequities.deepsnap.snapshotsequencenumber"
#define IEXEQUITIES_DEEPSNAP_SNAPSHOT_SEQUENCE_NUMBER_TYPE        FT_INT64
#define IEXEQUITIES_DEEPSNAP_SNAPSHOT_SEQUENCE_NUMBER_DISPLAY     BASE_DEC
#define IEXEQUITIES_DEEPSNAP_SNAPSHOT_SEQUENCE_NUMBER_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_SNAPSHOT_SEQUENCE_NUMBER_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_SNAPSHOT_SEQUENCE_NUMBER_SIZE        8

static unsigned
parse_iexequities_deepsnap_snapshot_sequence_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_snapshot_sequence_number, tvb, offset, IEXEQUITIES_DEEPSNAP_SNAPSHOT_SEQUENCE_NUMBER_SIZE, IEXEQUITIES_DEEPSNAP_SNAPSHOT_SEQUENCE_NUMBER_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_SNAPSHOT_SEQUENCE_NUMBER_SIZE;
}

/* Stream Offset */
#define IEXEQUITIES_DEEPSNAP_STREAM_OFFSET_NAME        "Stream Offset"
#define IEXEQUITIES_DEEPSNAP_STREAM_OFFSET_DESCRIPTION "Byte offset of the data stream"
#define IEXEQUITIES_DEEPSNAP_STREAM_OFFSET_FILTER      "iexequities.deepsnap.streamoffset"
#define IEXEQUITIES_DEEPSNAP_STREAM_OFFSET_TYPE        FT_INT64
#define IEXEQUITIES_DEEPSNAP_STREAM_OFFSET_DISPLAY     BASE_DEC
#define IEXEQUITIES_DEEPSNAP_STREAM_OFFSET_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_STREAM_OFFSET_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_STREAM_OFFSET_SIZE        8

static unsigned
parse_iexequities_deepsnap_stream_offset(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_stream_offset, tvb, offset, IEXEQUITIES_DEEPSNAP_STREAM_OFFSET_SIZE, IEXEQUITIES_DEEPSNAP_STREAM_OFFSET_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_STREAM_OFFSET_SIZE;
}

/* Symbol */
#define IEXEQUITIES_DEEPSNAP_SYMBOL_NAME        "Symbol"
#define IEXEQUITIES_DEEPSNAP_SYMBOL_DESCRIPTION "Security identifier"
#define IEXEQUITIES_DEEPSNAP_SYMBOL_FILTER      "iexequities.deepsnap.symbol"
#define IEXEQUITIES_DEEPSNAP_SYMBOL_TYPE        FT_STRING
#define IEXEQUITIES_DEEPSNAP_SYMBOL_DISPLAY     BASE_NONE
#define IEXEQUITIES_DEEPSNAP_SYMBOL_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_SYMBOL_ENCODING    ENC_ASCII
#define IEXEQUITIES_DEEPSNAP_SYMBOL_SIZE        8

static unsigned
parse_iexequities_deepsnap_symbol(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    char *text = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, IEXEQUITIES_DEEPSNAP_SYMBOL_SIZE, IEXEQUITIES_DEEPSNAP_SYMBOL_ENCODING);

    /* The spaces filling the field out are no part of the value */
    text = g_strchomp(text);

    proto_tree_add_string(tree, hf_iexequities_deepsnap_symbol, tvb, offset, IEXEQUITIES_DEEPSNAP_SYMBOL_SIZE, text);

    return offset + IEXEQUITIES_DEEPSNAP_SYMBOL_SIZE;
}

/* System Event */
#define IEXEQUITIES_DEEPSNAP_SYSTEM_EVENT_NAME        "System Event"
#define IEXEQUITIES_DEEPSNAP_SYSTEM_EVENT_DESCRIPTION "System event identifier"
#define IEXEQUITIES_DEEPSNAP_SYSTEM_EVENT_FILTER      "iexequities.deepsnap.systemevent"
#define IEXEQUITIES_DEEPSNAP_SYSTEM_EVENT_TYPE        FT_CHAR
#define IEXEQUITIES_DEEPSNAP_SYSTEM_EVENT_DISPLAY     BASE_HEX
#define IEXEQUITIES_DEEPSNAP_SYSTEM_EVENT_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_SYSTEM_EVENT_ENCODING    ENC_ASCII
#define IEXEQUITIES_DEEPSNAP_SYSTEM_EVENT_SIZE        1

static const value_string iexequities_deepsnap_system_event_vals[] = {
    { 'O', "Start Of Messages" },
    { 'S', "Start Of System Hours" },
    { 'R', "Start Of Regular Market Hours" },
    { 'M', "End Of Regular Market Hours" },
    { 'E', "End Of System Hours" },
    { 'C', "End Of Messages" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deepsnap_system_event(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_system_event, tvb, offset, IEXEQUITIES_DEEPSNAP_SYSTEM_EVENT_SIZE, IEXEQUITIES_DEEPSNAP_SYSTEM_EVENT_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_SYSTEM_EVENT_SIZE;
}

/* Test Security */
#define IEXEQUITIES_DEEPSNAP_TEST_SECURITY_NAME        "Test Security"
#define IEXEQUITIES_DEEPSNAP_TEST_SECURITY_DESCRIPTION "Symbol is a test security"
#define IEXEQUITIES_DEEPSNAP_TEST_SECURITY_FILTER      "iexequities.deepsnap.testsecurity"
#define IEXEQUITIES_DEEPSNAP_TEST_SECURITY_TYPE        FT_BOOLEAN
#define IEXEQUITIES_DEEPSNAP_TEST_SECURITY_DISPLAY     8
#define IEXEQUITIES_DEEPSNAP_TEST_SECURITY_MASK        0x80

/* Timestamp */
#define IEXEQUITIES_DEEPSNAP_TIMESTAMP_NAME        "Timestamp"
#define IEXEQUITIES_DEEPSNAP_TIMESTAMP_DESCRIPTION "Time stamp of the system event"
#define IEXEQUITIES_DEEPSNAP_TIMESTAMP_FILTER      "iexequities.deepsnap.timestamp"
#define IEXEQUITIES_DEEPSNAP_TIMESTAMP_TYPE        FT_ABSOLUTE_TIME
#define IEXEQUITIES_DEEPSNAP_TIMESTAMP_DISPLAY     ABSOLUTE_TIME_UTC
#define IEXEQUITIES_DEEPSNAP_TIMESTAMP_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_TIMESTAMP_ENCODING    ENC_TIME_NSECS | ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_TIMESTAMP_SIZE        8

static unsigned
parse_iexequities_deepsnap_timestamp(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_timestamp, tvb, offset, IEXEQUITIES_DEEPSNAP_TIMESTAMP_SIZE, IEXEQUITIES_DEEPSNAP_TIMESTAMP_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_TIMESTAMP_SIZE;
}

/* Trade Id */
#define IEXEQUITIES_DEEPSNAP_TRADE_ID_NAME        "Trade Id"
#define IEXEQUITIES_DEEPSNAP_TRADE_ID_DESCRIPTION "IEX Generated Identifier. Trade ID is also"
#define IEXEQUITIES_DEEPSNAP_TRADE_ID_FILTER      "iexequities.deepsnap.tradeid"
#define IEXEQUITIES_DEEPSNAP_TRADE_ID_TYPE        FT_INT64
#define IEXEQUITIES_DEEPSNAP_TRADE_ID_DISPLAY     BASE_DEC
#define IEXEQUITIES_DEEPSNAP_TRADE_ID_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_TRADE_ID_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_TRADE_ID_SIZE        8

static unsigned
parse_iexequities_deepsnap_trade_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_trade_id, tvb, offset, IEXEQUITIES_DEEPSNAP_TRADE_ID_SIZE, IEXEQUITIES_DEEPSNAP_TRADE_ID_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_TRADE_ID_SIZE;
}

/* Trade Through Exempt */
#define IEXEQUITIES_DEEPSNAP_TRADE_THROUGH_EXEMPT_NAME        "Trade Through Exempt"
#define IEXEQUITIES_DEEPSNAP_TRADE_THROUGH_EXEMPT_DESCRIPTION "Trade is not subject to Rule 611"
#define IEXEQUITIES_DEEPSNAP_TRADE_THROUGH_EXEMPT_FILTER      "iexequities.deepsnap.tradethroughexempt"
#define IEXEQUITIES_DEEPSNAP_TRADE_THROUGH_EXEMPT_TYPE        FT_BOOLEAN
#define IEXEQUITIES_DEEPSNAP_TRADE_THROUGH_EXEMPT_DISPLAY     8
#define IEXEQUITIES_DEEPSNAP_TRADE_THROUGH_EXEMPT_MASK        0x10

/* Trading Status */
#define IEXEQUITIES_DEEPSNAP_TRADING_STATUS_NAME        "Trading Status"
#define IEXEQUITIES_DEEPSNAP_TRADING_STATUS_DESCRIPTION "Trading status identifier"
#define IEXEQUITIES_DEEPSNAP_TRADING_STATUS_FILTER      "iexequities.deepsnap.tradingstatus"
#define IEXEQUITIES_DEEPSNAP_TRADING_STATUS_TYPE        FT_CHAR
#define IEXEQUITIES_DEEPSNAP_TRADING_STATUS_DISPLAY     BASE_HEX
#define IEXEQUITIES_DEEPSNAP_TRADING_STATUS_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_TRADING_STATUS_ENCODING    ENC_ASCII
#define IEXEQUITIES_DEEPSNAP_TRADING_STATUS_SIZE        1

static const value_string iexequities_deepsnap_trading_status_vals[] = {
    { 'H', "Trading Halted Across All Us Equity Markets" },
    { 'O', "Trading Halt Released Into An Order Acceptance Period On Iex" },
    { 'P', "Trading Paused And Order Acceptance Period On Iex" },
    { 'T', "Trading On Iex" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deepsnap_trading_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_trading_status, tvb, offset, IEXEQUITIES_DEEPSNAP_TRADING_STATUS_SIZE, IEXEQUITIES_DEEPSNAP_TRADING_STATUS_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_TRADING_STATUS_SIZE;
}

/* Unused 3 */
#define IEXEQUITIES_DEEPSNAP_UNUSED_3_NAME        "Unused 3"
#define IEXEQUITIES_DEEPSNAP_UNUSED_3_DESCRIPTION "Unused"
#define IEXEQUITIES_DEEPSNAP_UNUSED_3_FILTER      "iexequities.deepsnap.unused3"
#define IEXEQUITIES_DEEPSNAP_UNUSED_3_TYPE        FT_UINT8
#define IEXEQUITIES_DEEPSNAP_UNUSED_3_DISPLAY     BASE_DEC
#define IEXEQUITIES_DEEPSNAP_UNUSED_3_MASK        0x07

/* Unused 5 */
#define IEXEQUITIES_DEEPSNAP_UNUSED_5_NAME        "Unused 5"
#define IEXEQUITIES_DEEPSNAP_UNUSED_5_DESCRIPTION "Unused"
#define IEXEQUITIES_DEEPSNAP_UNUSED_5_FILTER      "iexequities.deepsnap.unused5"
#define IEXEQUITIES_DEEPSNAP_UNUSED_5_TYPE        FT_UINT8
#define IEXEQUITIES_DEEPSNAP_UNUSED_5_DISPLAY     BASE_DEC
#define IEXEQUITIES_DEEPSNAP_UNUSED_5_MASK        0x1F

/* Upper Auction Collar */
#define IEXEQUITIES_DEEPSNAP_UPPER_AUCTION_COLLAR_NAME        "Upper Auction Collar"
#define IEXEQUITIES_DEEPSNAP_UPPER_AUCTION_COLLAR_DESCRIPTION "Upper threshold price of the auction collar, if any"
#define IEXEQUITIES_DEEPSNAP_UPPER_AUCTION_COLLAR_FILTER      "iexequities.deepsnap.upperauctioncollar"
#define IEXEQUITIES_DEEPSNAP_UPPER_AUCTION_COLLAR_TYPE        FT_INT64
#define IEXEQUITIES_DEEPSNAP_UPPER_AUCTION_COLLAR_DISPLAY     BASE_CUSTOM
#define IEXEQUITIES_DEEPSNAP_UPPER_AUCTION_COLLAR_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_UPPER_AUCTION_COLLAR_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_UPPER_AUCTION_COLLAR_SIZE        8

static unsigned
parse_iexequities_deepsnap_upper_auction_collar(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_upper_auction_collar, tvb, offset, IEXEQUITIES_DEEPSNAP_UPPER_AUCTION_COLLAR_SIZE, IEXEQUITIES_DEEPSNAP_UPPER_AUCTION_COLLAR_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_UPPER_AUCTION_COLLAR_SIZE;
}

/* Version */
#define IEXEQUITIES_DEEPSNAP_VERSION_NAME        "Version"
#define IEXEQUITIES_DEEPSNAP_VERSION_DESCRIPTION "Version of transport specification"
#define IEXEQUITIES_DEEPSNAP_VERSION_FILTER      "iexequities.deepsnap.version"
#define IEXEQUITIES_DEEPSNAP_VERSION_TYPE        FT_UINT8
#define IEXEQUITIES_DEEPSNAP_VERSION_DISPLAY     BASE_DEC
#define IEXEQUITIES_DEEPSNAP_VERSION_MASK        0x0
#define IEXEQUITIES_DEEPSNAP_VERSION_ENCODING    ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_VERSION_SIZE        1

static unsigned
parse_iexequities_deepsnap_version(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deepsnap_version, tvb, offset, IEXEQUITIES_DEEPSNAP_VERSION_SIZE, IEXEQUITIES_DEEPSNAP_VERSION_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_VERSION_SIZE;
}

/* When Issued */
#define IEXEQUITIES_DEEPSNAP_WHEN_ISSUED_NAME        "When Issued"
#define IEXEQUITIES_DEEPSNAP_WHEN_ISSUED_DESCRIPTION "Symbol is a when issued security"
#define IEXEQUITIES_DEEPSNAP_WHEN_ISSUED_FILTER      "iexequities.deepsnap.whenissued"
#define IEXEQUITIES_DEEPSNAP_WHEN_ISSUED_TYPE        FT_BOOLEAN
#define IEXEQUITIES_DEEPSNAP_WHEN_ISSUED_DISPLAY     8
#define IEXEQUITIES_DEEPSNAP_WHEN_ISSUED_MASK        0x40

/*
 * IexEquities Deep Structs
 */

/* Security Directory Flags */
#define IEXEQUITIES_DEEPSNAP_SECURITY_DIRECTORY_FLAGS_NAME     "Security Directory Flags"
#define IEXEQUITIES_DEEPSNAP_SECURITY_DIRECTORY_FLAGS_FILTER   "iexequities.deepsnap.securitydirectoryflags"
#define IEXEQUITIES_DEEPSNAP_SECURITY_DIRECTORY_FLAGS_TYPE     FT_UINT8
#define IEXEQUITIES_DEEPSNAP_SECURITY_DIRECTORY_FLAGS_DISPLAY  BASE_HEX
#define IEXEQUITIES_DEEPSNAP_SECURITY_DIRECTORY_FLAGS_MASK     0x0
#define IEXEQUITIES_DEEPSNAP_SECURITY_DIRECTORY_FLAGS_ENCODING ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_SECURITY_DIRECTORY_FLAGS_SIZE     1

static int * const iexequities_deepsnap_security_directory_flags_fields[] = {
    &hf_iexequities_deepsnap_test_security,
    &hf_iexequities_deepsnap_when_issued,
    &hf_iexequities_deepsnap_etp,
    &hf_iexequities_deepsnap_unused_5,
    NULL
};

static unsigned
parse_iexequities_deepsnap_security_directory_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_iexequities_deepsnap_security_directory_flags,
        ett_iexequities_deepsnap_security_directory_flags, iexequities_deepsnap_security_directory_flags_fields, IEXEQUITIES_DEEPSNAP_SECURITY_DIRECTORY_FLAGS_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_SECURITY_DIRECTORY_FLAGS_SIZE;
}

/* Sale Condition Flags */
#define IEXEQUITIES_DEEPSNAP_SALE_CONDITION_FLAGS_NAME     "Sale Condition Flags"
#define IEXEQUITIES_DEEPSNAP_SALE_CONDITION_FLAGS_FILTER   "iexequities.deepsnap.saleconditionflags"
#define IEXEQUITIES_DEEPSNAP_SALE_CONDITION_FLAGS_TYPE     FT_UINT8
#define IEXEQUITIES_DEEPSNAP_SALE_CONDITION_FLAGS_DISPLAY  BASE_HEX
#define IEXEQUITIES_DEEPSNAP_SALE_CONDITION_FLAGS_MASK     0x0
#define IEXEQUITIES_DEEPSNAP_SALE_CONDITION_FLAGS_ENCODING ENC_LITTLE_ENDIAN
#define IEXEQUITIES_DEEPSNAP_SALE_CONDITION_FLAGS_SIZE     1

static int * const iexequities_deepsnap_sale_condition_flags_fields[] = {
    &hf_iexequities_deepsnap_intermarket_sweep,
    &hf_iexequities_deepsnap_extended_hours,
    &hf_iexequities_deepsnap_odd_lot,
    &hf_iexequities_deepsnap_trade_through_exempt,
    &hf_iexequities_deepsnap_single_price_cross_trade,
    &hf_iexequities_deepsnap_unused_3,
    NULL
};

static unsigned
parse_iexequities_deepsnap_sale_condition_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_iexequities_deepsnap_sale_condition_flags,
        ett_iexequities_deepsnap_sale_condition_flags, iexequities_deepsnap_sale_condition_flags_fields, IEXEQUITIES_DEEPSNAP_SALE_CONDITION_FLAGS_ENCODING);

    return offset + IEXEQUITIES_DEEPSNAP_SALE_CONDITION_FLAGS_SIZE;
}

/* Message and group dissect methods */
static unsigned dissect_iexequities_deepsnap_message_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deepsnap_snapshot_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deepsnap_error_response(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deepsnap_snapshot_start(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deepsnap_snapshot_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deepsnap_iextp_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deepsnap_snapshot_end(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deepsnap_system_event(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deepsnap_security_directory(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deepsnap_trading_status(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deepsnap_retail_liquidity_indicator(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deepsnap_operational_halt_status(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deepsnap_short_sale_price_test_status(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deepsnap_security_event(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deepsnap_price_level_buy_update(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deepsnap_price_level_sell_update(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deepsnap_trade_report(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deepsnap_official_price(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deepsnap_trade_break(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deepsnap_auction_information(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deepsnap_message_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
static unsigned dissect_iexequities_deepsnap_iex_tp_message_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t iex_tp_message_type);

/* Message Header */
static unsigned
dissect_iexequities_deepsnap_message_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (iexequities_deepsnap_show_headers) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_iexequities_deepsnap_message_header, &item, "Message Header");
    }

    unsigned start = offset;

    offset = parse_iexequities_deepsnap_message_length(tvb, pinfo, group, offset);
    offset = parse_iexequities_deepsnap_message_type(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Snapshot Request Message */
static unsigned
dissect_iexequities_deepsnap_snapshot_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deepsnap_authentication_token(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_channel_id(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_session_id(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_minimum_sequence_number(tvb, pinfo, tree, offset);

    return offset;
}

/* Error Response Message */
static unsigned
dissect_iexequities_deepsnap_error_response(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deepsnap_reject_reason_code(tvb, pinfo, tree, offset);

    return offset;
}

/* Snapshot Start Message */
static unsigned
dissect_iexequities_deepsnap_snapshot_start(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deepsnap_snapshot_length(tvb, pinfo, tree, offset);

    return offset;
}

/* Snapshot Data Message */
static unsigned
dissect_iexequities_deepsnap_snapshot_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;

    offset = dissect_iexequities_deepsnap_iextp_header(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_iex_tp_message_block_length(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_iex_tp_message_length(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_iex_tp_message_type(tvb, pinfo, tree, offset);

    uint32_t iex_tp_message_type = tvb_get_uint8(tvb, start + 44);

    offset = dissect_iexequities_deepsnap_iex_tp_message_data(tvb, pinfo, tree, offset, iex_tp_message_type);

    return offset;
}

/* Iextp Header */
static unsigned
dissect_iexequities_deepsnap_iextp_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (iexequities_deepsnap_show_headers) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_iexequities_deepsnap_iextp_header, &item, "Iextp Header");
    }

    unsigned start = offset;

    offset = parse_iexequities_deepsnap_version(tvb, pinfo, group, offset);
    if (iexequities_deepsnap_show_padding) { proto_tree_add_item(group, hf_iexequities_deepsnap_reserved, tvb, offset, IEXEQUITIES_DEEPSNAP_RESERVED_SIZE, IEXEQUITIES_DEEPSNAP_RESERVED_ENCODING); } offset += IEXEQUITIES_DEEPSNAP_RESERVED_SIZE;
    offset = parse_iexequities_deepsnap_message_protocol_id(tvb, pinfo, group, offset);
    offset = parse_iexequities_deepsnap_channel_id(tvb, pinfo, group, offset);
    offset = parse_iexequities_deepsnap_session_id(tvb, pinfo, group, offset);
    offset = parse_iexequities_deepsnap_payload_length(tvb, pinfo, group, offset);
    offset = parse_iexequities_deepsnap_message_count(tvb, pinfo, group, offset);
    offset = parse_iexequities_deepsnap_stream_offset(tvb, pinfo, group, offset);
    offset = parse_iexequities_deepsnap_first_message_sequence_number(tvb, pinfo, group, offset);
    offset = parse_iexequities_deepsnap_send_time(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Snapshot End Message */
static unsigned
dissect_iexequities_deepsnap_snapshot_end(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deepsnap_snapshot_sequence_number(tvb, pinfo, tree, offset);

    return offset;
}

/* System Event Message */
static unsigned
dissect_iexequities_deepsnap_system_event(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deepsnap_system_event(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_timestamp(tvb, pinfo, tree, offset);

    return offset;
}

/* Security Directory Message */
static unsigned
dissect_iexequities_deepsnap_security_directory(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deepsnap_security_directory_flags(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_symbol(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_round_lot_size(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_adjusted_poc_price(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_luld_tier(tvb, pinfo, tree, offset);

    return offset;
}

/* Trading Status Message */
static unsigned
dissect_iexequities_deepsnap_trading_status(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deepsnap_trading_status(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_symbol(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_reason(tvb, pinfo, tree, offset);

    return offset;
}

/* Retail Liquidity Indicator Message */
static unsigned
dissect_iexequities_deepsnap_retail_liquidity_indicator(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deepsnap_retail_liquidity_indicator(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_symbol(tvb, pinfo, tree, offset);

    return offset;
}

/* Operational Halt Status Message */
static unsigned
dissect_iexequities_deepsnap_operational_halt_status(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deepsnap_operational_halt_status(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_symbol(tvb, pinfo, tree, offset);

    return offset;
}

/* Short Sale Price Test Status Message */
static unsigned
dissect_iexequities_deepsnap_short_sale_price_test_status(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deepsnap_short_sale_price_test_status(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_symbol(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_detail(tvb, pinfo, tree, offset);

    return offset;
}

/* Security Event Message */
static unsigned
dissect_iexequities_deepsnap_security_event(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deepsnap_security_event(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_symbol(tvb, pinfo, tree, offset);

    return offset;
}

/* Price Level Buy Update Message */
static unsigned
dissect_iexequities_deepsnap_price_level_buy_update(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deepsnap_event_flags(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_symbol(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_size(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Price Level Sell Update Message */
static unsigned
dissect_iexequities_deepsnap_price_level_sell_update(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deepsnap_event_flags(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_symbol(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_size(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Report Message */
static unsigned
dissect_iexequities_deepsnap_trade_report(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deepsnap_sale_condition_flags(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_symbol(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_size(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_price(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_trade_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Official Price Message */
static unsigned
dissect_iexequities_deepsnap_official_price(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deepsnap_price_type(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_symbol(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_official_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Break Message */
static unsigned
dissect_iexequities_deepsnap_trade_break(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deepsnap_sale_condition_flags(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_symbol(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_size(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_price(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_trade_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Auction Information Message */
static unsigned
dissect_iexequities_deepsnap_auction_information(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deepsnap_auction_type(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_symbol(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_paired_shares(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_reference_price(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_indicative_clearing_price(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_imbalance_shares(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_imbalance_side(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_extension_number(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_scheduled_auction_time(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_auction_book_clearing_price(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_collar_reference_price(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_lower_auction_collar(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deepsnap_upper_auction_collar(tvb, pinfo, tree, offset);

    return offset;
}

/*
 * IexEquities Deep Parse Trees, a dispatch per distinct branch definition
 */

static const value_string iexequities_deepsnap_messages[] = {
    { IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_SNAPSHOT_REQUEST, "Snapshot Request Message" },
    { IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_ERROR_RESPONSE, "Error Response Message" },
    { IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_SNAPSHOT_START, "Snapshot Start Message" },
    { IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_SNAPSHOT_DATA, "Snapshot Data Message" },
    { IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_SNAPSHOT_END, "Snapshot End Message" },
    { 0, NULL }
};

/* Message Data: dispatch on message_type */
static unsigned
dissect_iexequities_deepsnap_message_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type)
{
    switch (message_type) {
    case IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_SNAPSHOT_REQUEST:
        return dissect_iexequities_deepsnap_snapshot_request(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_ERROR_RESPONSE:
        return dissect_iexequities_deepsnap_error_response(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_SNAPSHOT_START:
        return dissect_iexequities_deepsnap_snapshot_start(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_SNAPSHOT_DATA:
        return dissect_iexequities_deepsnap_snapshot_data(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_SNAPSHOT_END:
        return dissect_iexequities_deepsnap_snapshot_end(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string iexequities_deepsnap_iex_tp_message_data_messages[] = {
    { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_SECURITY_DIRECTORY, "Security Directory Message" },
    { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_TRADING_STATUS, "Trading Status Message" },
    { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_RETAIL_LIQUIDITY_INDICATOR, "Retail Liquidity Indicator Message" },
    { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_OPERATIONAL_HALT_STATUS, "Operational Halt Status Message" },
    { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_SHORT_SALE_PRICE_TEST_STATUS, "Short Sale Price Test Status Message" },
    { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_SECURITY_EVENT, "Security Event Message" },
    { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_PRICE_LEVEL_BUY_UPDATE, "Price Level Buy Update Message" },
    { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_PRICE_LEVEL_SELL_UPDATE, "Price Level Sell Update Message" },
    { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_TRADE_REPORT, "Trade Report Message" },
    { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_OFFICIAL_PRICE, "Official Price Message" },
    { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_TRADE_BREAK, "Trade Break Message" },
    { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_AUCTION_INFORMATION, "Auction Information Message" },
    { 0, NULL }
};

/* Iex Tp Message Data: dispatch on iex_tp_message_type */
static unsigned
dissect_iexequities_deepsnap_iex_tp_message_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t iex_tp_message_type)
{
    switch (iex_tp_message_type) {
    case IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_iexequities_deepsnap_system_event(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_SECURITY_DIRECTORY:
        return dissect_iexequities_deepsnap_security_directory(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_TRADING_STATUS:
        return dissect_iexequities_deepsnap_trading_status(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_RETAIL_LIQUIDITY_INDICATOR:
        return dissect_iexequities_deepsnap_retail_liquidity_indicator(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_OPERATIONAL_HALT_STATUS:
        return dissect_iexequities_deepsnap_operational_halt_status(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_SHORT_SALE_PRICE_TEST_STATUS:
        return dissect_iexequities_deepsnap_short_sale_price_test_status(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_SECURITY_EVENT:
        return dissect_iexequities_deepsnap_security_event(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_PRICE_LEVEL_BUY_UPDATE:
        return dissect_iexequities_deepsnap_price_level_buy_update(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_PRICE_LEVEL_SELL_UPDATE:
        return dissect_iexequities_deepsnap_price_level_sell_update(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_TRADE_REPORT:
        return dissect_iexequities_deepsnap_trade_report(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_OFFICIAL_PRICE:
        return dissect_iexequities_deepsnap_official_price(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_TRADE_BREAK:
        return dissect_iexequities_deepsnap_trade_break(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_AUCTION_INFORMATION:
        return dissect_iexequities_deepsnap_auction_information(tvb, pinfo, tree, offset);
    }

    return offset;
}

/* Show preference of the dispatched message */
static bool
iexequities_deepsnap_show(uint32_t message_type)
{
    switch (message_type) {
    case IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_SNAPSHOT_REQUEST:
        return iexequities_deepsnap_show_application_messages;
    case IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_ERROR_RESPONSE:
        return iexequities_deepsnap_show_application_messages;
    case IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_SNAPSHOT_START:
        return iexequities_deepsnap_show_application_messages;
    case IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_SNAPSHOT_DATA:
        return iexequities_deepsnap_show_application_messages;
    case IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_SNAPSHOT_END:
        return iexequities_deepsnap_show_application_messages;
    }

    return true;
}

typedef struct iexequities_deepsnap_parse iexequities_deepsnap_parse;

struct iexequities_deepsnap_parse {
    const value_string *messages;
    unsigned (*dissect)(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
};

static const iexequities_deepsnap_parse iexequities_deepsnap_parse_v16 = { iexequities_deepsnap_messages, dissect_iexequities_deepsnap_message_data };

/* Parse tree of the selected version */
static const iexequities_deepsnap_parse *
iexequities_deepsnap_parse_for(int version)
{
    switch (version) {
    default:
        return &iexequities_deepsnap_parse_v16;
    }
}

/* IexEquities Deep message size adjusts the declared length */
#define IEXEQUITIES_DEEPSNAP_MESSAGE_ADJUSTMENT 2

/* One length prefixed message, returns the consumed size */
static unsigned
dissect_iexequities_deepsnap_message(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const iexequities_deepsnap_parse *parse)
{
    uint32_t message_length = tvb_get_letohs(tvb, offset);
    uint32_t message_type = tvb_get_uint8(tvb, offset + 2);

    const char *name = val_to_str(pinfo->pool, message_type, parse->messages, "Unknown (%u)");

    proto_tree *message = iexequities_deepsnap_show(message_type)
        ? proto_tree_add_subtree(tree, tvb, offset, message_length + IEXEQUITIES_DEEPSNAP_MESSAGE_ADJUSTMENT, ett_iexequities_deepsnap_message, NULL, name)
        : tree;

    unsigned position = offset;

    position = dissect_iexequities_deepsnap_message_header(tvb, pinfo, message, position);

    position = parse->dissect(tvb, pinfo, message, position, message_type);

    /* The parsed fields must account for the declared length exactly */
    if (position != offset + message_length + IEXEQUITIES_DEEPSNAP_MESSAGE_ADJUSTMENT) {
        expert_add_info(pinfo, message, &ei_iexequities_deepsnap_length);
    }

    /* A message of no length would be read again from the same place: the packet ends here */
    if (message_length + IEXEQUITIES_DEEPSNAP_MESSAGE_ADJUSTMENT == 0) {
        return tvb_reported_length(tvb) - offset;
    }

    return message_length + IEXEQUITIES_DEEPSNAP_MESSAGE_ADJUSTMENT;
}

/* Framed messages to the end of the stream, a partial
   frame asks the transport for its remaining bytes */
static unsigned
dissect_iexequities_deepsnap_messages(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const iexequities_deepsnap_parse *parse)
{
    uint32_t messages = 0;

    while (offset < tvb_reported_length(tvb)) {
        unsigned remaining = tvb_reported_length(tvb) - offset;

        if (remaining < 2) {
            pinfo->desegment_offset = (int)offset;
            pinfo->desegment_len = DESEGMENT_ONE_MORE_SEGMENT;
            if (messages > 0) { col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u SNAP %s", messages, messages == 1 ? "Message" : "Messages"); }
            return tvb_captured_length(tvb);
        }

        unsigned frame = tvb_get_letohs(tvb, offset) + IEXEQUITIES_DEEPSNAP_MESSAGE_ADJUSTMENT;

        if (frame < 2) {
            break;
        }

        if (remaining < frame) {
            pinfo->desegment_offset = (int)offset;
            pinfo->desegment_len = frame - remaining;
            if (messages > 0) { col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u SNAP %s", messages, messages == 1 ? "Message" : "Messages"); }
            return tvb_captured_length(tvb);
        }

        offset += dissect_iexequities_deepsnap_message(tvb, pinfo, tree, offset, parse);
        messages++;
    }

    col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u SNAP %s", messages, messages == 1 ? "Message" : "Messages");

    return offset;
}

/* Packet: header then counted messages */
static int
dissect_iexequities_deepsnap(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    col_set_str(pinfo->cinfo, COL_PROTOCOL, IEXEQUITIES_DEEPSNAP_PROTOCOL_SHORT);
    col_clear(pinfo->cinfo, COL_INFO);

    proto_item *item = proto_tree_add_item(tree, proto_iexequities_deepsnap, tvb, 0, -1, ENC_NA);
    proto_tree *packet = proto_item_add_subtree(item, ett_iexequities_deepsnap);

    uint64_t seconds = (uint64_t)pinfo->abs_ts.secs;
    int version = iexequities_deepsnap_version(seconds);

    proto_item_append_text(item, " %s", iexequities_deepsnap_version_name(version));

    const iexequities_deepsnap_parse *parse = iexequities_deepsnap_parse_for(version);
    unsigned position = 0;

    position = dissect_iexequities_deepsnap_messages(tvb, pinfo, packet, position, parse);

    return (int)position;
}

/* The fewest bytes any frame of the protocol holds, a header without messages */
#define IEXEQUITIES_DEEPSNAP_MINIMUM_SIZE 3

/* The frame travels on a port the feed is assigned, the ports are the
   deployment's and held by preference */
static bool
iexequities_deepsnap_heur_port(packet_info *pinfo)
{
    return value_is_in_range(iexequities_deepsnap_pref_ports, pinfo->destport)
        || value_is_in_range(iexequities_deepsnap_pref_ports, pinfo->srcport);
}

/* The first frame's declared length fits the stream */
static bool
iexequities_deepsnap_heur_frame(tvbuff_t *tvb)
{
    int frame = (int)(tvb_get_letohs(tvb, 0) + IEXEQUITIES_DEEPSNAP_MESSAGE_ADJUSTMENT);

    return frame >= IEXEQUITIES_DEEPSNAP_HEADER_SIZE && frame <= (int)tvb_reported_length(tvb);
}

/* Does the frame pass every test of Packet? */
static bool
iexequities_deepsnap_heur_accepts(tvbuff_t *tvb, packet_info *pinfo)
{
    if (!iexequities_deepsnap_heur_port(pinfo)) {
        return false;
    }

    if (!iexequities_deepsnap_heur_frame(tvb)) {
        return false;
    }

    return true;
}

/* Recognize the protocol by the port it travels on */
static bool
dissect_iexequities_deepsnap_heur(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    if (tvb_captured_length(tvb) < IEXEQUITIES_DEEPSNAP_MINIMUM_SIZE) {
        return false;
    }

    if (!iexequities_deepsnap_heur_accepts(tvb, pinfo)) {
        return false;
    }

    dissect_iexequities_deepsnap(tvb, pinfo, tree, data);

    return true;
}

/*
 * IexEquities Deep Registration
 */

void
proto_register_iexequities_deepsnap(void)
{
    static hf_register_info hf[] = {

        /* Fields */
        { &hf_iexequities_deepsnap_adjusted_poc_price,
            { IEXEQUITIES_DEEPSNAP_ADJUSTED_POC_PRICE_NAME,
              IEXEQUITIES_DEEPSNAP_ADJUSTED_POC_PRICE_FILTER,
              IEXEQUITIES_DEEPSNAP_ADJUSTED_POC_PRICE_TYPE,
              IEXEQUITIES_DEEPSNAP_ADJUSTED_POC_PRICE_DISPLAY,
              CF_FUNC(iexequities_deepsnap_format_decimal_4_64),
              IEXEQUITIES_DEEPSNAP_ADJUSTED_POC_PRICE_MASK,
              IEXEQUITIES_DEEPSNAP_ADJUSTED_POC_PRICE_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_auction_book_clearing_price,
            { IEXEQUITIES_DEEPSNAP_AUCTION_BOOK_CLEARING_PRICE_NAME,
              IEXEQUITIES_DEEPSNAP_AUCTION_BOOK_CLEARING_PRICE_FILTER,
              IEXEQUITIES_DEEPSNAP_AUCTION_BOOK_CLEARING_PRICE_TYPE,
              IEXEQUITIES_DEEPSNAP_AUCTION_BOOK_CLEARING_PRICE_DISPLAY,
              CF_FUNC(iexequities_deepsnap_format_decimal_4_64),
              IEXEQUITIES_DEEPSNAP_AUCTION_BOOK_CLEARING_PRICE_MASK,
              IEXEQUITIES_DEEPSNAP_AUCTION_BOOK_CLEARING_PRICE_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_auction_type,
            { IEXEQUITIES_DEEPSNAP_AUCTION_TYPE_NAME,
              IEXEQUITIES_DEEPSNAP_AUCTION_TYPE_FILTER,
              IEXEQUITIES_DEEPSNAP_AUCTION_TYPE_TYPE,
              IEXEQUITIES_DEEPSNAP_AUCTION_TYPE_DISPLAY,
              VALS(iexequities_deepsnap_auction_type_vals),
              IEXEQUITIES_DEEPSNAP_AUCTION_TYPE_MASK,
              IEXEQUITIES_DEEPSNAP_AUCTION_TYPE_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_authentication_token,
            { IEXEQUITIES_DEEPSNAP_AUTHENTICATION_TOKEN_NAME,
              IEXEQUITIES_DEEPSNAP_AUTHENTICATION_TOKEN_FILTER,
              IEXEQUITIES_DEEPSNAP_AUTHENTICATION_TOKEN_TYPE,
              IEXEQUITIES_DEEPSNAP_AUTHENTICATION_TOKEN_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_AUTHENTICATION_TOKEN_MASK,
              IEXEQUITIES_DEEPSNAP_AUTHENTICATION_TOKEN_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_channel_id,
            { IEXEQUITIES_DEEPSNAP_CHANNEL_ID_NAME,
              IEXEQUITIES_DEEPSNAP_CHANNEL_ID_FILTER,
              IEXEQUITIES_DEEPSNAP_CHANNEL_ID_TYPE,
              IEXEQUITIES_DEEPSNAP_CHANNEL_ID_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_CHANNEL_ID_MASK,
              IEXEQUITIES_DEEPSNAP_CHANNEL_ID_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_collar_reference_price,
            { IEXEQUITIES_DEEPSNAP_COLLAR_REFERENCE_PRICE_NAME,
              IEXEQUITIES_DEEPSNAP_COLLAR_REFERENCE_PRICE_FILTER,
              IEXEQUITIES_DEEPSNAP_COLLAR_REFERENCE_PRICE_TYPE,
              IEXEQUITIES_DEEPSNAP_COLLAR_REFERENCE_PRICE_DISPLAY,
              CF_FUNC(iexequities_deepsnap_format_decimal_4_64),
              IEXEQUITIES_DEEPSNAP_COLLAR_REFERENCE_PRICE_MASK,
              IEXEQUITIES_DEEPSNAP_COLLAR_REFERENCE_PRICE_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_detail,
            { IEXEQUITIES_DEEPSNAP_DETAIL_NAME,
              IEXEQUITIES_DEEPSNAP_DETAIL_FILTER,
              IEXEQUITIES_DEEPSNAP_DETAIL_TYPE,
              IEXEQUITIES_DEEPSNAP_DETAIL_DISPLAY,
              VALS(iexequities_deepsnap_detail_vals),
              IEXEQUITIES_DEEPSNAP_DETAIL_MASK,
              IEXEQUITIES_DEEPSNAP_DETAIL_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_event_flags,
            { IEXEQUITIES_DEEPSNAP_EVENT_FLAGS_NAME,
              IEXEQUITIES_DEEPSNAP_EVENT_FLAGS_FILTER,
              IEXEQUITIES_DEEPSNAP_EVENT_FLAGS_TYPE,
              IEXEQUITIES_DEEPSNAP_EVENT_FLAGS_DISPLAY,
              VALS(iexequities_deepsnap_event_flags_vals),
              IEXEQUITIES_DEEPSNAP_EVENT_FLAGS_MASK,
              IEXEQUITIES_DEEPSNAP_EVENT_FLAGS_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_extension_number,
            { IEXEQUITIES_DEEPSNAP_EXTENSION_NUMBER_NAME,
              IEXEQUITIES_DEEPSNAP_EXTENSION_NUMBER_FILTER,
              IEXEQUITIES_DEEPSNAP_EXTENSION_NUMBER_TYPE,
              IEXEQUITIES_DEEPSNAP_EXTENSION_NUMBER_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_EXTENSION_NUMBER_MASK,
              IEXEQUITIES_DEEPSNAP_EXTENSION_NUMBER_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_first_message_sequence_number,
            { IEXEQUITIES_DEEPSNAP_FIRST_MESSAGE_SEQUENCE_NUMBER_NAME,
              IEXEQUITIES_DEEPSNAP_FIRST_MESSAGE_SEQUENCE_NUMBER_FILTER,
              IEXEQUITIES_DEEPSNAP_FIRST_MESSAGE_SEQUENCE_NUMBER_TYPE,
              IEXEQUITIES_DEEPSNAP_FIRST_MESSAGE_SEQUENCE_NUMBER_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_FIRST_MESSAGE_SEQUENCE_NUMBER_MASK,
              IEXEQUITIES_DEEPSNAP_FIRST_MESSAGE_SEQUENCE_NUMBER_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_iex_tp_message_block_length,
            { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_BLOCK_LENGTH_NAME,
              IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_BLOCK_LENGTH_FILTER,
              IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_BLOCK_LENGTH_TYPE,
              IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_BLOCK_LENGTH_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_BLOCK_LENGTH_MASK,
              IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_BLOCK_LENGTH_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_iex_tp_message_length,
            { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_LENGTH_NAME,
              IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_LENGTH_FILTER,
              IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_LENGTH_TYPE,
              IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_LENGTH_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_LENGTH_MASK,
              IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_LENGTH_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_iex_tp_message_type,
            { IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_NAME,
              IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_FILTER,
              IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_TYPE,
              IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_DISPLAY,
              VALS(iexequities_deepsnap_iex_tp_message_type_vals),
              IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_MASK,
              IEXEQUITIES_DEEPSNAP_IEX_TP_MESSAGE_TYPE_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_imbalance_shares,
            { IEXEQUITIES_DEEPSNAP_IMBALANCE_SHARES_NAME,
              IEXEQUITIES_DEEPSNAP_IMBALANCE_SHARES_FILTER,
              IEXEQUITIES_DEEPSNAP_IMBALANCE_SHARES_TYPE,
              IEXEQUITIES_DEEPSNAP_IMBALANCE_SHARES_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_IMBALANCE_SHARES_MASK,
              IEXEQUITIES_DEEPSNAP_IMBALANCE_SHARES_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_imbalance_side,
            { IEXEQUITIES_DEEPSNAP_IMBALANCE_SIDE_NAME,
              IEXEQUITIES_DEEPSNAP_IMBALANCE_SIDE_FILTER,
              IEXEQUITIES_DEEPSNAP_IMBALANCE_SIDE_TYPE,
              IEXEQUITIES_DEEPSNAP_IMBALANCE_SIDE_DISPLAY,
              VALS(iexequities_deepsnap_imbalance_side_vals),
              IEXEQUITIES_DEEPSNAP_IMBALANCE_SIDE_MASK,
              IEXEQUITIES_DEEPSNAP_IMBALANCE_SIDE_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_indicative_clearing_price,
            { IEXEQUITIES_DEEPSNAP_INDICATIVE_CLEARING_PRICE_NAME,
              IEXEQUITIES_DEEPSNAP_INDICATIVE_CLEARING_PRICE_FILTER,
              IEXEQUITIES_DEEPSNAP_INDICATIVE_CLEARING_PRICE_TYPE,
              IEXEQUITIES_DEEPSNAP_INDICATIVE_CLEARING_PRICE_DISPLAY,
              CF_FUNC(iexequities_deepsnap_format_decimal_4_64),
              IEXEQUITIES_DEEPSNAP_INDICATIVE_CLEARING_PRICE_MASK,
              IEXEQUITIES_DEEPSNAP_INDICATIVE_CLEARING_PRICE_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_lower_auction_collar,
            { IEXEQUITIES_DEEPSNAP_LOWER_AUCTION_COLLAR_NAME,
              IEXEQUITIES_DEEPSNAP_LOWER_AUCTION_COLLAR_FILTER,
              IEXEQUITIES_DEEPSNAP_LOWER_AUCTION_COLLAR_TYPE,
              IEXEQUITIES_DEEPSNAP_LOWER_AUCTION_COLLAR_DISPLAY,
              CF_FUNC(iexequities_deepsnap_format_decimal_4_64),
              IEXEQUITIES_DEEPSNAP_LOWER_AUCTION_COLLAR_MASK,
              IEXEQUITIES_DEEPSNAP_LOWER_AUCTION_COLLAR_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_luld_tier,
            { IEXEQUITIES_DEEPSNAP_LULD_TIER_NAME,
              IEXEQUITIES_DEEPSNAP_LULD_TIER_FILTER,
              IEXEQUITIES_DEEPSNAP_LULD_TIER_TYPE,
              IEXEQUITIES_DEEPSNAP_LULD_TIER_DISPLAY,
              VALS(iexequities_deepsnap_luld_tier_vals),
              IEXEQUITIES_DEEPSNAP_LULD_TIER_MASK,
              IEXEQUITIES_DEEPSNAP_LULD_TIER_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_message_count,
            { IEXEQUITIES_DEEPSNAP_MESSAGE_COUNT_NAME,
              IEXEQUITIES_DEEPSNAP_MESSAGE_COUNT_FILTER,
              IEXEQUITIES_DEEPSNAP_MESSAGE_COUNT_TYPE,
              IEXEQUITIES_DEEPSNAP_MESSAGE_COUNT_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_MESSAGE_COUNT_MASK,
              IEXEQUITIES_DEEPSNAP_MESSAGE_COUNT_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_message_length,
            { IEXEQUITIES_DEEPSNAP_MESSAGE_LENGTH_NAME,
              IEXEQUITIES_DEEPSNAP_MESSAGE_LENGTH_FILTER,
              IEXEQUITIES_DEEPSNAP_MESSAGE_LENGTH_TYPE,
              IEXEQUITIES_DEEPSNAP_MESSAGE_LENGTH_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_MESSAGE_LENGTH_MASK,
              IEXEQUITIES_DEEPSNAP_MESSAGE_LENGTH_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_message_protocol_id,
            { IEXEQUITIES_DEEPSNAP_MESSAGE_PROTOCOL_ID_NAME,
              IEXEQUITIES_DEEPSNAP_MESSAGE_PROTOCOL_ID_FILTER,
              IEXEQUITIES_DEEPSNAP_MESSAGE_PROTOCOL_ID_TYPE,
              IEXEQUITIES_DEEPSNAP_MESSAGE_PROTOCOL_ID_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_MESSAGE_PROTOCOL_ID_MASK,
              IEXEQUITIES_DEEPSNAP_MESSAGE_PROTOCOL_ID_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_message_type,
            { IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_NAME,
              IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_FILTER,
              IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_TYPE,
              IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_DISPLAY,
              VALS(iexequities_deepsnap_message_type_vals),
              IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_MASK,
              IEXEQUITIES_DEEPSNAP_MESSAGE_TYPE_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_minimum_sequence_number,
            { IEXEQUITIES_DEEPSNAP_MINIMUM_SEQUENCE_NUMBER_NAME,
              IEXEQUITIES_DEEPSNAP_MINIMUM_SEQUENCE_NUMBER_FILTER,
              IEXEQUITIES_DEEPSNAP_MINIMUM_SEQUENCE_NUMBER_TYPE,
              IEXEQUITIES_DEEPSNAP_MINIMUM_SEQUENCE_NUMBER_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_MINIMUM_SEQUENCE_NUMBER_MASK,
              IEXEQUITIES_DEEPSNAP_MINIMUM_SEQUENCE_NUMBER_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_official_price,
            { IEXEQUITIES_DEEPSNAP_OFFICIAL_PRICE_NAME,
              IEXEQUITIES_DEEPSNAP_OFFICIAL_PRICE_FILTER,
              IEXEQUITIES_DEEPSNAP_OFFICIAL_PRICE_TYPE,
              IEXEQUITIES_DEEPSNAP_OFFICIAL_PRICE_DISPLAY,
              CF_FUNC(iexequities_deepsnap_format_decimal_4_64),
              IEXEQUITIES_DEEPSNAP_OFFICIAL_PRICE_MASK,
              IEXEQUITIES_DEEPSNAP_OFFICIAL_PRICE_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_operational_halt_status,
            { IEXEQUITIES_DEEPSNAP_OPERATIONAL_HALT_STATUS_NAME,
              IEXEQUITIES_DEEPSNAP_OPERATIONAL_HALT_STATUS_FILTER,
              IEXEQUITIES_DEEPSNAP_OPERATIONAL_HALT_STATUS_TYPE,
              IEXEQUITIES_DEEPSNAP_OPERATIONAL_HALT_STATUS_DISPLAY,
              VALS(iexequities_deepsnap_operational_halt_status_vals),
              IEXEQUITIES_DEEPSNAP_OPERATIONAL_HALT_STATUS_MASK,
              IEXEQUITIES_DEEPSNAP_OPERATIONAL_HALT_STATUS_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_paired_shares,
            { IEXEQUITIES_DEEPSNAP_PAIRED_SHARES_NAME,
              IEXEQUITIES_DEEPSNAP_PAIRED_SHARES_FILTER,
              IEXEQUITIES_DEEPSNAP_PAIRED_SHARES_TYPE,
              IEXEQUITIES_DEEPSNAP_PAIRED_SHARES_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_PAIRED_SHARES_MASK,
              IEXEQUITIES_DEEPSNAP_PAIRED_SHARES_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_payload_length,
            { IEXEQUITIES_DEEPSNAP_PAYLOAD_LENGTH_NAME,
              IEXEQUITIES_DEEPSNAP_PAYLOAD_LENGTH_FILTER,
              IEXEQUITIES_DEEPSNAP_PAYLOAD_LENGTH_TYPE,
              IEXEQUITIES_DEEPSNAP_PAYLOAD_LENGTH_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_PAYLOAD_LENGTH_MASK,
              IEXEQUITIES_DEEPSNAP_PAYLOAD_LENGTH_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_price,
            { IEXEQUITIES_DEEPSNAP_PRICE_NAME,
              IEXEQUITIES_DEEPSNAP_PRICE_FILTER,
              IEXEQUITIES_DEEPSNAP_PRICE_TYPE,
              IEXEQUITIES_DEEPSNAP_PRICE_DISPLAY,
              CF_FUNC(iexequities_deepsnap_format_decimal_4_64),
              IEXEQUITIES_DEEPSNAP_PRICE_MASK,
              IEXEQUITIES_DEEPSNAP_PRICE_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_price_type,
            { IEXEQUITIES_DEEPSNAP_PRICE_TYPE_NAME,
              IEXEQUITIES_DEEPSNAP_PRICE_TYPE_FILTER,
              IEXEQUITIES_DEEPSNAP_PRICE_TYPE_TYPE,
              IEXEQUITIES_DEEPSNAP_PRICE_TYPE_DISPLAY,
              VALS(iexequities_deepsnap_price_type_vals),
              IEXEQUITIES_DEEPSNAP_PRICE_TYPE_MASK,
              IEXEQUITIES_DEEPSNAP_PRICE_TYPE_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_reason,
            { IEXEQUITIES_DEEPSNAP_REASON_NAME,
              IEXEQUITIES_DEEPSNAP_REASON_FILTER,
              IEXEQUITIES_DEEPSNAP_REASON_TYPE,
              IEXEQUITIES_DEEPSNAP_REASON_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_REASON_MASK,
              IEXEQUITIES_DEEPSNAP_REASON_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_reference_price,
            { IEXEQUITIES_DEEPSNAP_REFERENCE_PRICE_NAME,
              IEXEQUITIES_DEEPSNAP_REFERENCE_PRICE_FILTER,
              IEXEQUITIES_DEEPSNAP_REFERENCE_PRICE_TYPE,
              IEXEQUITIES_DEEPSNAP_REFERENCE_PRICE_DISPLAY,
              CF_FUNC(iexequities_deepsnap_format_decimal_4_64),
              IEXEQUITIES_DEEPSNAP_REFERENCE_PRICE_MASK,
              IEXEQUITIES_DEEPSNAP_REFERENCE_PRICE_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_reject_reason_code,
            { IEXEQUITIES_DEEPSNAP_REJECT_REASON_CODE_NAME,
              IEXEQUITIES_DEEPSNAP_REJECT_REASON_CODE_FILTER,
              IEXEQUITIES_DEEPSNAP_REJECT_REASON_CODE_TYPE,
              IEXEQUITIES_DEEPSNAP_REJECT_REASON_CODE_DISPLAY,
              VALS(iexequities_deepsnap_reject_reason_code_vals),
              IEXEQUITIES_DEEPSNAP_REJECT_REASON_CODE_MASK,
              IEXEQUITIES_DEEPSNAP_REJECT_REASON_CODE_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_reserved,
            { IEXEQUITIES_DEEPSNAP_RESERVED_NAME,
              IEXEQUITIES_DEEPSNAP_RESERVED_FILTER,
              IEXEQUITIES_DEEPSNAP_RESERVED_TYPE,
              IEXEQUITIES_DEEPSNAP_RESERVED_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_RESERVED_MASK,
              IEXEQUITIES_DEEPSNAP_RESERVED_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_retail_liquidity_indicator,
            { IEXEQUITIES_DEEPSNAP_RETAIL_LIQUIDITY_INDICATOR_NAME,
              IEXEQUITIES_DEEPSNAP_RETAIL_LIQUIDITY_INDICATOR_FILTER,
              IEXEQUITIES_DEEPSNAP_RETAIL_LIQUIDITY_INDICATOR_TYPE,
              IEXEQUITIES_DEEPSNAP_RETAIL_LIQUIDITY_INDICATOR_DISPLAY,
              VALS(iexequities_deepsnap_retail_liquidity_indicator_vals),
              IEXEQUITIES_DEEPSNAP_RETAIL_LIQUIDITY_INDICATOR_MASK,
              IEXEQUITIES_DEEPSNAP_RETAIL_LIQUIDITY_INDICATOR_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_round_lot_size,
            { IEXEQUITIES_DEEPSNAP_ROUND_LOT_SIZE_NAME,
              IEXEQUITIES_DEEPSNAP_ROUND_LOT_SIZE_FILTER,
              IEXEQUITIES_DEEPSNAP_ROUND_LOT_SIZE_TYPE,
              IEXEQUITIES_DEEPSNAP_ROUND_LOT_SIZE_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_ROUND_LOT_SIZE_MASK,
              IEXEQUITIES_DEEPSNAP_ROUND_LOT_SIZE_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_scheduled_auction_time,
            { IEXEQUITIES_DEEPSNAP_SCHEDULED_AUCTION_TIME_NAME,
              IEXEQUITIES_DEEPSNAP_SCHEDULED_AUCTION_TIME_FILTER,
              IEXEQUITIES_DEEPSNAP_SCHEDULED_AUCTION_TIME_TYPE,
              IEXEQUITIES_DEEPSNAP_SCHEDULED_AUCTION_TIME_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_SCHEDULED_AUCTION_TIME_MASK,
              IEXEQUITIES_DEEPSNAP_SCHEDULED_AUCTION_TIME_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_security_event,
            { IEXEQUITIES_DEEPSNAP_SECURITY_EVENT_NAME,
              IEXEQUITIES_DEEPSNAP_SECURITY_EVENT_FILTER,
              IEXEQUITIES_DEEPSNAP_SECURITY_EVENT_TYPE,
              IEXEQUITIES_DEEPSNAP_SECURITY_EVENT_DISPLAY,
              VALS(iexequities_deepsnap_security_event_vals),
              IEXEQUITIES_DEEPSNAP_SECURITY_EVENT_MASK,
              IEXEQUITIES_DEEPSNAP_SECURITY_EVENT_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_send_time,
            { IEXEQUITIES_DEEPSNAP_SEND_TIME_NAME,
              IEXEQUITIES_DEEPSNAP_SEND_TIME_FILTER,
              IEXEQUITIES_DEEPSNAP_SEND_TIME_TYPE,
              IEXEQUITIES_DEEPSNAP_SEND_TIME_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_SEND_TIME_MASK,
              IEXEQUITIES_DEEPSNAP_SEND_TIME_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_session_id,
            { IEXEQUITIES_DEEPSNAP_SESSION_ID_NAME,
              IEXEQUITIES_DEEPSNAP_SESSION_ID_FILTER,
              IEXEQUITIES_DEEPSNAP_SESSION_ID_TYPE,
              IEXEQUITIES_DEEPSNAP_SESSION_ID_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_SESSION_ID_MASK,
              IEXEQUITIES_DEEPSNAP_SESSION_ID_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_short_sale_price_test_status,
            { IEXEQUITIES_DEEPSNAP_SHORT_SALE_PRICE_TEST_STATUS_NAME,
              IEXEQUITIES_DEEPSNAP_SHORT_SALE_PRICE_TEST_STATUS_FILTER,
              IEXEQUITIES_DEEPSNAP_SHORT_SALE_PRICE_TEST_STATUS_TYPE,
              IEXEQUITIES_DEEPSNAP_SHORT_SALE_PRICE_TEST_STATUS_DISPLAY,
              VALS(iexequities_deepsnap_short_sale_price_test_status_vals),
              IEXEQUITIES_DEEPSNAP_SHORT_SALE_PRICE_TEST_STATUS_MASK,
              IEXEQUITIES_DEEPSNAP_SHORT_SALE_PRICE_TEST_STATUS_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_size,
            { IEXEQUITIES_DEEPSNAP_SIZE_NAME,
              IEXEQUITIES_DEEPSNAP_SIZE_FILTER,
              IEXEQUITIES_DEEPSNAP_SIZE_TYPE,
              IEXEQUITIES_DEEPSNAP_SIZE_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_SIZE_MASK,
              IEXEQUITIES_DEEPSNAP_SIZE_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_snapshot_length,
            { IEXEQUITIES_DEEPSNAP_SNAPSHOT_LENGTH_NAME,
              IEXEQUITIES_DEEPSNAP_SNAPSHOT_LENGTH_FILTER,
              IEXEQUITIES_DEEPSNAP_SNAPSHOT_LENGTH_TYPE,
              IEXEQUITIES_DEEPSNAP_SNAPSHOT_LENGTH_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_SNAPSHOT_LENGTH_MASK,
              IEXEQUITIES_DEEPSNAP_SNAPSHOT_LENGTH_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_snapshot_sequence_number,
            { IEXEQUITIES_DEEPSNAP_SNAPSHOT_SEQUENCE_NUMBER_NAME,
              IEXEQUITIES_DEEPSNAP_SNAPSHOT_SEQUENCE_NUMBER_FILTER,
              IEXEQUITIES_DEEPSNAP_SNAPSHOT_SEQUENCE_NUMBER_TYPE,
              IEXEQUITIES_DEEPSNAP_SNAPSHOT_SEQUENCE_NUMBER_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_SNAPSHOT_SEQUENCE_NUMBER_MASK,
              IEXEQUITIES_DEEPSNAP_SNAPSHOT_SEQUENCE_NUMBER_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_stream_offset,
            { IEXEQUITIES_DEEPSNAP_STREAM_OFFSET_NAME,
              IEXEQUITIES_DEEPSNAP_STREAM_OFFSET_FILTER,
              IEXEQUITIES_DEEPSNAP_STREAM_OFFSET_TYPE,
              IEXEQUITIES_DEEPSNAP_STREAM_OFFSET_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_STREAM_OFFSET_MASK,
              IEXEQUITIES_DEEPSNAP_STREAM_OFFSET_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_symbol,
            { IEXEQUITIES_DEEPSNAP_SYMBOL_NAME,
              IEXEQUITIES_DEEPSNAP_SYMBOL_FILTER,
              IEXEQUITIES_DEEPSNAP_SYMBOL_TYPE,
              IEXEQUITIES_DEEPSNAP_SYMBOL_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_SYMBOL_MASK,
              IEXEQUITIES_DEEPSNAP_SYMBOL_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_system_event,
            { IEXEQUITIES_DEEPSNAP_SYSTEM_EVENT_NAME,
              IEXEQUITIES_DEEPSNAP_SYSTEM_EVENT_FILTER,
              IEXEQUITIES_DEEPSNAP_SYSTEM_EVENT_TYPE,
              IEXEQUITIES_DEEPSNAP_SYSTEM_EVENT_DISPLAY,
              VALS(iexequities_deepsnap_system_event_vals),
              IEXEQUITIES_DEEPSNAP_SYSTEM_EVENT_MASK,
              IEXEQUITIES_DEEPSNAP_SYSTEM_EVENT_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_timestamp,
            { IEXEQUITIES_DEEPSNAP_TIMESTAMP_NAME,
              IEXEQUITIES_DEEPSNAP_TIMESTAMP_FILTER,
              IEXEQUITIES_DEEPSNAP_TIMESTAMP_TYPE,
              IEXEQUITIES_DEEPSNAP_TIMESTAMP_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_TIMESTAMP_MASK,
              IEXEQUITIES_DEEPSNAP_TIMESTAMP_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_trade_id,
            { IEXEQUITIES_DEEPSNAP_TRADE_ID_NAME,
              IEXEQUITIES_DEEPSNAP_TRADE_ID_FILTER,
              IEXEQUITIES_DEEPSNAP_TRADE_ID_TYPE,
              IEXEQUITIES_DEEPSNAP_TRADE_ID_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_TRADE_ID_MASK,
              IEXEQUITIES_DEEPSNAP_TRADE_ID_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_trading_status,
            { IEXEQUITIES_DEEPSNAP_TRADING_STATUS_NAME,
              IEXEQUITIES_DEEPSNAP_TRADING_STATUS_FILTER,
              IEXEQUITIES_DEEPSNAP_TRADING_STATUS_TYPE,
              IEXEQUITIES_DEEPSNAP_TRADING_STATUS_DISPLAY,
              VALS(iexequities_deepsnap_trading_status_vals),
              IEXEQUITIES_DEEPSNAP_TRADING_STATUS_MASK,
              IEXEQUITIES_DEEPSNAP_TRADING_STATUS_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_upper_auction_collar,
            { IEXEQUITIES_DEEPSNAP_UPPER_AUCTION_COLLAR_NAME,
              IEXEQUITIES_DEEPSNAP_UPPER_AUCTION_COLLAR_FILTER,
              IEXEQUITIES_DEEPSNAP_UPPER_AUCTION_COLLAR_TYPE,
              IEXEQUITIES_DEEPSNAP_UPPER_AUCTION_COLLAR_DISPLAY,
              CF_FUNC(iexequities_deepsnap_format_decimal_4_64),
              IEXEQUITIES_DEEPSNAP_UPPER_AUCTION_COLLAR_MASK,
              IEXEQUITIES_DEEPSNAP_UPPER_AUCTION_COLLAR_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_version,
            { IEXEQUITIES_DEEPSNAP_VERSION_NAME,
              IEXEQUITIES_DEEPSNAP_VERSION_FILTER,
              IEXEQUITIES_DEEPSNAP_VERSION_TYPE,
              IEXEQUITIES_DEEPSNAP_VERSION_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_VERSION_MASK,
              IEXEQUITIES_DEEPSNAP_VERSION_DESCRIPTION,
              HFILL } },

        /* Bit Fields */
        { &hf_iexequities_deepsnap_etp,
            { IEXEQUITIES_DEEPSNAP_ETP_NAME,
              IEXEQUITIES_DEEPSNAP_ETP_FILTER,
              IEXEQUITIES_DEEPSNAP_ETP_TYPE,
              IEXEQUITIES_DEEPSNAP_ETP_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_ETP_MASK,
              IEXEQUITIES_DEEPSNAP_ETP_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_extended_hours,
            { IEXEQUITIES_DEEPSNAP_EXTENDED_HOURS_NAME,
              IEXEQUITIES_DEEPSNAP_EXTENDED_HOURS_FILTER,
              IEXEQUITIES_DEEPSNAP_EXTENDED_HOURS_TYPE,
              IEXEQUITIES_DEEPSNAP_EXTENDED_HOURS_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_EXTENDED_HOURS_MASK,
              IEXEQUITIES_DEEPSNAP_EXTENDED_HOURS_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_intermarket_sweep,
            { IEXEQUITIES_DEEPSNAP_INTERMARKET_SWEEP_NAME,
              IEXEQUITIES_DEEPSNAP_INTERMARKET_SWEEP_FILTER,
              IEXEQUITIES_DEEPSNAP_INTERMARKET_SWEEP_TYPE,
              IEXEQUITIES_DEEPSNAP_INTERMARKET_SWEEP_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_INTERMARKET_SWEEP_MASK,
              IEXEQUITIES_DEEPSNAP_INTERMARKET_SWEEP_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_odd_lot,
            { IEXEQUITIES_DEEPSNAP_ODD_LOT_NAME,
              IEXEQUITIES_DEEPSNAP_ODD_LOT_FILTER,
              IEXEQUITIES_DEEPSNAP_ODD_LOT_TYPE,
              IEXEQUITIES_DEEPSNAP_ODD_LOT_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_ODD_LOT_MASK,
              NULL,
              HFILL } },
        { &hf_iexequities_deepsnap_single_price_cross_trade,
            { IEXEQUITIES_DEEPSNAP_SINGLE_PRICE_CROSS_TRADE_NAME,
              IEXEQUITIES_DEEPSNAP_SINGLE_PRICE_CROSS_TRADE_FILTER,
              IEXEQUITIES_DEEPSNAP_SINGLE_PRICE_CROSS_TRADE_TYPE,
              IEXEQUITIES_DEEPSNAP_SINGLE_PRICE_CROSS_TRADE_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_SINGLE_PRICE_CROSS_TRADE_MASK,
              IEXEQUITIES_DEEPSNAP_SINGLE_PRICE_CROSS_TRADE_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_test_security,
            { IEXEQUITIES_DEEPSNAP_TEST_SECURITY_NAME,
              IEXEQUITIES_DEEPSNAP_TEST_SECURITY_FILTER,
              IEXEQUITIES_DEEPSNAP_TEST_SECURITY_TYPE,
              IEXEQUITIES_DEEPSNAP_TEST_SECURITY_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_TEST_SECURITY_MASK,
              IEXEQUITIES_DEEPSNAP_TEST_SECURITY_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_trade_through_exempt,
            { IEXEQUITIES_DEEPSNAP_TRADE_THROUGH_EXEMPT_NAME,
              IEXEQUITIES_DEEPSNAP_TRADE_THROUGH_EXEMPT_FILTER,
              IEXEQUITIES_DEEPSNAP_TRADE_THROUGH_EXEMPT_TYPE,
              IEXEQUITIES_DEEPSNAP_TRADE_THROUGH_EXEMPT_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_TRADE_THROUGH_EXEMPT_MASK,
              IEXEQUITIES_DEEPSNAP_TRADE_THROUGH_EXEMPT_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_unused_3,
            { IEXEQUITIES_DEEPSNAP_UNUSED_3_NAME,
              IEXEQUITIES_DEEPSNAP_UNUSED_3_FILTER,
              IEXEQUITIES_DEEPSNAP_UNUSED_3_TYPE,
              IEXEQUITIES_DEEPSNAP_UNUSED_3_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_UNUSED_3_MASK,
              IEXEQUITIES_DEEPSNAP_UNUSED_3_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_unused_5,
            { IEXEQUITIES_DEEPSNAP_UNUSED_5_NAME,
              IEXEQUITIES_DEEPSNAP_UNUSED_5_FILTER,
              IEXEQUITIES_DEEPSNAP_UNUSED_5_TYPE,
              IEXEQUITIES_DEEPSNAP_UNUSED_5_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_UNUSED_5_MASK,
              IEXEQUITIES_DEEPSNAP_UNUSED_5_DESCRIPTION,
              HFILL } },
        { &hf_iexequities_deepsnap_when_issued,
            { IEXEQUITIES_DEEPSNAP_WHEN_ISSUED_NAME,
              IEXEQUITIES_DEEPSNAP_WHEN_ISSUED_FILTER,
              IEXEQUITIES_DEEPSNAP_WHEN_ISSUED_TYPE,
              IEXEQUITIES_DEEPSNAP_WHEN_ISSUED_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_WHEN_ISSUED_MASK,
              IEXEQUITIES_DEEPSNAP_WHEN_ISSUED_DESCRIPTION,
              HFILL } },

        /* Bitfields */
        { &hf_iexequities_deepsnap_security_directory_flags,
            { IEXEQUITIES_DEEPSNAP_SECURITY_DIRECTORY_FLAGS_NAME,
              IEXEQUITIES_DEEPSNAP_SECURITY_DIRECTORY_FLAGS_FILTER,
              IEXEQUITIES_DEEPSNAP_SECURITY_DIRECTORY_FLAGS_TYPE,
              IEXEQUITIES_DEEPSNAP_SECURITY_DIRECTORY_FLAGS_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_SECURITY_DIRECTORY_FLAGS_MASK,
              NULL,
              HFILL } },
        { &hf_iexequities_deepsnap_sale_condition_flags,
            { IEXEQUITIES_DEEPSNAP_SALE_CONDITION_FLAGS_NAME,
              IEXEQUITIES_DEEPSNAP_SALE_CONDITION_FLAGS_FILTER,
              IEXEQUITIES_DEEPSNAP_SALE_CONDITION_FLAGS_TYPE,
              IEXEQUITIES_DEEPSNAP_SALE_CONDITION_FLAGS_DISPLAY,
              NULL,
              IEXEQUITIES_DEEPSNAP_SALE_CONDITION_FLAGS_MASK,
              NULL,
              HFILL } },
    };

    static int *ett[] = {
        &ett_iexequities_deepsnap,
        &ett_iexequities_deepsnap_header,
        &ett_iexequities_deepsnap_message,
        &ett_iexequities_deepsnap_security_directory_flags,
        &ett_iexequities_deepsnap_sale_condition_flags,
        &ett_iexequities_deepsnap_message_header,
        &ett_iexequities_deepsnap_iextp_header,
    };

    static ei_register_info ei[] = {
        { &ei_iexequities_deepsnap_length,
            { IEXEQUITIES_DEEPSNAP_LENGTH_EXPERT_FILTER,
              IEXEQUITIES_DEEPSNAP_LENGTH_EXPERT_GROUP,
              IEXEQUITIES_DEEPSNAP_LENGTH_EXPERT_SEVERITY,
              IEXEQUITIES_DEEPSNAP_LENGTH_EXPERT_SUMMARY,
              EXPFILL } },
    };

    proto_iexequities_deepsnap = proto_register_protocol(IEXEQUITIES_DEEPSNAP_PROTOCOL_NAME, IEXEQUITIES_DEEPSNAP_PROTOCOL_SHORT, IEXEQUITIES_DEEPSNAP_PROTOCOL_FILTER);

    proto_register_field_array(proto_iexequities_deepsnap, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    expert_module_t *expert_iexequities_deepsnap = expert_register_protocol(proto_iexequities_deepsnap);
    expert_register_field_array(expert_iexequities_deepsnap, ei, array_length(ei));

    module_t *preferences = prefs_register_protocol(proto_iexequities_deepsnap, NULL);

    prefs_register_enum_preference(
        preferences,
        IEXEQUITIES_DEEPSNAP_VERSION_PREFERENCE_NAME,
        IEXEQUITIES_DEEPSNAP_VERSION_PREFERENCE_TITLE,
        IEXEQUITIES_DEEPSNAP_VERSION_PREFERENCE_DESCRIPTION,
        &iexequities_deepsnap_pref_version,
        iexequities_deepsnap_pref_version_vals,
        false);

    prefs_register_bool_preference(
        preferences,
        IEXEQUITIES_DEEPSNAP_SHOW_HEADERS_PREFERENCE_NAME,
        IEXEQUITIES_DEEPSNAP_SHOW_HEADERS_PREFERENCE_TITLE,
        IEXEQUITIES_DEEPSNAP_SHOW_HEADERS_PREFERENCE_DESCRIPTION,
        &iexequities_deepsnap_show_headers);

    prefs_register_bool_preference(
        preferences,
        IEXEQUITIES_DEEPSNAP_SHOW_APPLICATION_MESSAGES_PREFERENCE_NAME,
        IEXEQUITIES_DEEPSNAP_SHOW_APPLICATION_MESSAGES_PREFERENCE_TITLE,
        IEXEQUITIES_DEEPSNAP_SHOW_APPLICATION_MESSAGES_PREFERENCE_DESCRIPTION,
        &iexequities_deepsnap_show_application_messages);

    prefs_register_bool_preference(
        preferences,
        IEXEQUITIES_DEEPSNAP_SHOW_PADDING_PREFERENCE_NAME,
        IEXEQUITIES_DEEPSNAP_SHOW_PADDING_PREFERENCE_TITLE,
        IEXEQUITIES_DEEPSNAP_SHOW_PADDING_PREFERENCE_DESCRIPTION,
        &iexequities_deepsnap_show_padding);

    prefs_register_uint_preference(
        preferences,
        IEXEQUITIES_DEEPSNAP_DECIMAL_PREFERENCE_NAME,
        IEXEQUITIES_DEEPSNAP_DECIMAL_PREFERENCE_TITLE,
        IEXEQUITIES_DEEPSNAP_DECIMAL_PREFERENCE_DESCRIPTION,
        10,
        &iexequities_deepsnap_pref_decimal_places);

    range_convert_str(
        wmem_epan_scope(),
        &iexequities_deepsnap_pref_ports,
        IEXEQUITIES_DEEPSNAP_PORTS_PREFERENCE_DEFAULT,
        IEXEQUITIES_DEEPSNAP_PORTS_PREFERENCE_MAXIMUM);
    prefs_register_range_preference(
        preferences,
        IEXEQUITIES_DEEPSNAP_PORTS_PREFERENCE_NAME,
        IEXEQUITIES_DEEPSNAP_PORTS_PREFERENCE_TITLE,
        IEXEQUITIES_DEEPSNAP_PORTS_PREFERENCE_DESCRIPTION,
        &iexequities_deepsnap_pref_ports,
        IEXEQUITIES_DEEPSNAP_PORTS_PREFERENCE_MAXIMUM);

    iexequities_deepsnap_handle = register_dissector(IEXEQUITIES_DEEPSNAP_PROTOCOL_FILTER, dissect_iexequities_deepsnap, proto_iexequities_deepsnap);
}

void
proto_reg_handoff_iexequities_deepsnap(void)
{
    heur_dissector_add("tcp", dissect_iexequities_deepsnap_heur, "IEX DEEP SNAP over TCP",
        "iexequities_deepsnap_tcp", proto_iexequities_deepsnap, HEURISTIC_ENABLE);

    dissector_add_for_decode_as("tcp.port", iexequities_deepsnap_handle);
}
