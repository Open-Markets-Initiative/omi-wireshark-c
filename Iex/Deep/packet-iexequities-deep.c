/* packet-iexequities-deep.c
 * IEX DEEP Wireshark Dissector
 *
 * Protocol:
 *   Organization: Investors Exchange
 *   Selection: automatic by send time, or forced by preference
 *   Versions:
 *     Version  Publication
 *     1.08     Tuesday, February 27, 2018
 *     1.06     Tuesday, February 27, 2018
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

void proto_register_iexequities_deep(void);
void proto_reg_handoff_iexequities_deep(void);

static dissector_handle_t iexequities_deep_handle;

static int proto_iexequities_deep;

/*
 * IexEquities Deep Header
 */

#define IEXEQUITIES_DEEP_HEADER_SIZE 40 /* Iextp Header */

/*
 * IexEquities Deep Field Handles
 */

static int hf_iexequities_deep_adjusted_poc_price;
static int hf_iexequities_deep_auction_book_clearing_price;
static int hf_iexequities_deep_auction_type;
static int hf_iexequities_deep_channel_id;
static int hf_iexequities_deep_collar_reference_price;
static int hf_iexequities_deep_detail;
static int hf_iexequities_deep_etp;
static int hf_iexequities_deep_event_flags;
static int hf_iexequities_deep_extended_hours;
static int hf_iexequities_deep_extension_number;
static int hf_iexequities_deep_first_message_sequence_number;
static int hf_iexequities_deep_imbalance_shares;
static int hf_iexequities_deep_imbalance_side;
static int hf_iexequities_deep_indicative_clearing_price;
static int hf_iexequities_deep_intermarket_sweep;
static int hf_iexequities_deep_lower_auction_collar;
static int hf_iexequities_deep_luld_tier;
static int hf_iexequities_deep_message_count;
static int hf_iexequities_deep_message_length;
static int hf_iexequities_deep_message_protocol_id;
static int hf_iexequities_deep_message_type;
static int hf_iexequities_deep_odd_lot;
static int hf_iexequities_deep_official_price;
static int hf_iexequities_deep_operational_halt_status;
static int hf_iexequities_deep_paired_shares;
static int hf_iexequities_deep_payload_length;
static int hf_iexequities_deep_price;
static int hf_iexequities_deep_price_type;
static int hf_iexequities_deep_reason;
static int hf_iexequities_deep_reference_price;
static int hf_iexequities_deep_reserved;
static int hf_iexequities_deep_retail_liquidity_indicator;
static int hf_iexequities_deep_round_lot_size;
static int hf_iexequities_deep_sale_condition_flags;
static int hf_iexequities_deep_scheduled_auction_time;
static int hf_iexequities_deep_security_directory_flags;
static int hf_iexequities_deep_security_event;
static int hf_iexequities_deep_send_time;
static int hf_iexequities_deep_session_id;
static int hf_iexequities_deep_short_sale_price_test_status;
static int hf_iexequities_deep_single_price_cross_trade;
static int hf_iexequities_deep_size;
static int hf_iexequities_deep_stream_offset;
static int hf_iexequities_deep_symbol;
static int hf_iexequities_deep_system_event;
static int hf_iexequities_deep_test_security;
static int hf_iexequities_deep_timestamp;
static int hf_iexequities_deep_trade_id;
static int hf_iexequities_deep_trade_through_exempt;
static int hf_iexequities_deep_trading_status;
static int hf_iexequities_deep_unused_3;
static int hf_iexequities_deep_unused_5;
static int hf_iexequities_deep_upper_auction_collar;
static int hf_iexequities_deep_version;
static int hf_iexequities_deep_when_issued;

/*
 * IexEquities Deep Subtrees
 */

static int ett_iexequities_deep;
static int ett_iexequities_deep_header;
static int ett_iexequities_deep_message;
static int ett_iexequities_deep_security_directory_flags;
static int ett_iexequities_deep_sale_condition_flags;
static int ett_iexequities_deep_message_header;

/*
 * IexEquities Deep Expert Information
 */

static expert_field ei_iexequities_deep_length;

/*
 * IexEquities Deep Preferences
 */


#define IEXEQUITIES_DEEP_VERSION_AUTOMATIC 0
#define IEXEQUITIES_DEEP_VERSION_1_08     1
#define IEXEQUITIES_DEEP_VERSION_1_06     2

static const enum_val_t iexequities_deep_pref_version_vals[] = {
    { "automatic", "Automatic (by send time)", IEXEQUITIES_DEEP_VERSION_AUTOMATIC },
    { "v1.08", "1.08", IEXEQUITIES_DEEP_VERSION_1_08 },
    { "v1.06", "1.06", IEXEQUITIES_DEEP_VERSION_1_06 },
    { NULL, NULL, 0 }
};

/* The version a frame was read with, for the protocol line */
static const char *
iexequities_deep_version_name(int version)
{
    switch (version) {
    case IEXEQUITIES_DEEP_VERSION_1_08:
        return "1.08";
    case IEXEQUITIES_DEEP_VERSION_1_06:
        return "1.06";
    }

    return "";
}

static int iexequities_deep_pref_version = IEXEQUITIES_DEEP_VERSION_AUTOMATIC;

/* Version effective times, seconds since the unix epoch */
#define IEXEQUITIES_DEEP_EFFECTIVE_1_08 UINT64_C(1633910400) /* 2021-10-11 */

/* Testing effective times, where a version went live apart from production */
#define IEXEQUITIES_DEEP_TESTING_EFFECTIVE_1_08 UINT64_C(1626652800) /* 2021-07-19 */

/* Environments the feed is published in, the destination endpoint names a frame's */
#define IEXEQUITIES_DEEP_ENVIRONMENT_AUTOMATIC 0
#define IEXEQUITIES_DEEP_ENVIRONMENT_PRODUCTION 1
#define IEXEQUITIES_DEEP_ENVIRONMENT_DISASTER_RECOVERY 2
#define IEXEQUITIES_DEEP_ENVIRONMENT_TESTING 3


static const enum_val_t iexequities_deep_environment_vals[] = {
    { "automatic", "Automatic (by destination)", IEXEQUITIES_DEEP_ENVIRONMENT_AUTOMATIC },
    { "production", "Production", IEXEQUITIES_DEEP_ENVIRONMENT_PRODUCTION },
    { "disasterrecovery", "Disaster Recovery", IEXEQUITIES_DEEP_ENVIRONMENT_DISASTER_RECOVERY },
    { "testing", "Testing", IEXEQUITIES_DEEP_ENVIRONMENT_TESTING },
    { NULL, NULL, 0 }
};

static int iexequities_deep_pref_environment = IEXEQUITIES_DEEP_ENVIRONMENT_AUTOMATIC;

/* Show preferences, one per message and struct */
static bool iexequities_deep_show_headers = true;
static bool iexequities_deep_show_application_messages = true;

/* Show padding preference */

static bool iexequities_deep_show_padding = false;

/* Decimal places shown, the wire precision by default */

static unsigned iexequities_deep_pref_decimal_places = 4;

/* Entries of a repeating group are numbered */

static bool iexequities_deep_pref_show_indexes = true;

/*
 * IexEquities Deep Methods
 */

/* Select the protocol version, from the preference or the capture
   clock in seconds since the unix epoch against the environment's
   dates, among the versions that can have written the schema the
   frame declares */
static int
iexequities_deep_version(uint64_t seconds, int environment)
{
    if (iexequities_deep_pref_version != IEXEQUITIES_DEEP_VERSION_AUTOMATIC) {
        return iexequities_deep_pref_version;
    }

    if (environment == IEXEQUITIES_DEEP_ENVIRONMENT_TESTING) {
        if (seconds >= IEXEQUITIES_DEEP_TESTING_EFFECTIVE_1_08) {
            return IEXEQUITIES_DEEP_VERSION_1_08;
        }

        return IEXEQUITIES_DEEP_VERSION_1_06;
    }

    if (seconds >= IEXEQUITIES_DEEP_EFFECTIVE_1_08) {
        return IEXEQUITIES_DEEP_VERSION_1_08;
    }

    return IEXEQUITIES_DEEP_VERSION_1_06;
}

/* Round the fraction to the preferred decimal places, half away from zero */
static void
iexequities_deep_decimal_places(char *buf)
{
    char *point = strchr(buf, '.');

    if (point == NULL) {
        return;
    }

    unsigned places = iexequities_deep_pref_decimal_places;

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
iexequities_deep_format_decimal_4_64(char *buf, uint64_t raw)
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

    iexequities_deep_decimal_places(buf);
}

/* Broadcast endpoints from the connectivity model */
typedef struct iexequities_deep_endpoint {
    uint8_t address[4];
    uint16_t port;
    int environment;
    const char *name;
} iexequities_deep_endpoint;

static const iexequities_deep_endpoint iexequities_deep_endpoints[] = {
    { { 233, 215, 21, 4 }, 10378, IEXEQUITIES_DEEP_ENVIRONMENT_PRODUCTION, "Feed A Equinix NY5" },
    { { 233, 215, 21, 132 }, 10378, IEXEQUITIES_DEEP_ENVIRONMENT_PRODUCTION, "Feed B Equinix NY5" },
    { { 233, 215, 21, 68 }, 10378, IEXEQUITIES_DEEP_ENVIRONMENT_DISASTER_RECOVERY, "Feed C Equinix CH4, Disaster Recovery" },
    { { 233, 215, 21, 241 }, 32001, IEXEQUITIES_DEEP_ENVIRONMENT_TESTING, "Feed I Equinix NY5, Testing" },
};

/* The published endpoint a frame was sent to, NULL for any other destination */
static const iexequities_deep_endpoint *
iexequities_deep_endpoint_of(packet_info *pinfo)
{
    if (pinfo->net_dst.type != AT_IPv4 || pinfo->net_dst.len != 4) {
        return NULL;
    }

    for (size_t index = 0; index < array_length(iexequities_deep_endpoints); index++) {
        const iexequities_deep_endpoint *endpoint = &iexequities_deep_endpoints[index];

        if (pinfo->destport == endpoint->port && memcmp(pinfo->net_dst.data, endpoint->address, 4) == 0) {
            return endpoint;
        }
    }

    return NULL;
}

/* Environment of a frame, from the preference or the published endpoint
   it was sent to, production for any other destination */
static int
iexequities_deep_environment(const iexequities_deep_endpoint *endpoint)
{
    if (iexequities_deep_pref_environment != IEXEQUITIES_DEEP_ENVIRONMENT_AUTOMATIC) {
        return iexequities_deep_pref_environment;
    }

    if (endpoint == NULL) {
        return IEXEQUITIES_DEEP_ENVIRONMENT_PRODUCTION;
    }

    return endpoint->environment;
}

/*
 * IexEquities Deep Fields
 */

/* Adjusted Poc Price */
#define IEXEQUITIES_DEEP_ADJUSTED_POC_PRICE_SIZE 8

static unsigned
parse_iexequities_deep_adjusted_poc_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_adjusted_poc_price, tvb, offset, IEXEQUITIES_DEEP_ADJUSTED_POC_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_ADJUSTED_POC_PRICE_SIZE;
}

/* Auction Book Clearing Price */
#define IEXEQUITIES_DEEP_AUCTION_BOOK_CLEARING_PRICE_SIZE 8

static unsigned
parse_iexequities_deep_auction_book_clearing_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_auction_book_clearing_price, tvb, offset, IEXEQUITIES_DEEP_AUCTION_BOOK_CLEARING_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_AUCTION_BOOK_CLEARING_PRICE_SIZE;
}

/* Auction Type */
#define IEXEQUITIES_DEEP_AUCTION_TYPE_SIZE 1

static const value_string iexequities_deep_auction_type_vals[] = {
    { 'O', "Opening Auction" },
    { 'C', "Closing Auction" },
    { 'I', "Ipo Auction" },
    { 'H', "Halt Auction" },
    { 'V', "Volatility Auction" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deep_auction_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_auction_type, tvb, offset, IEXEQUITIES_DEEP_AUCTION_TYPE_SIZE, ENC_ASCII);

    return offset + IEXEQUITIES_DEEP_AUCTION_TYPE_SIZE;
}

/* Channel Id */
#define IEXEQUITIES_DEEP_CHANNEL_ID_SIZE 4

static const value_string iexequities_deep_channel_id_vals[] = {
    { 1, "Iex Channel" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deep_channel_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_channel_id, tvb, offset, IEXEQUITIES_DEEP_CHANNEL_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_CHANNEL_ID_SIZE;
}

/* Collar Reference Price */
#define IEXEQUITIES_DEEP_COLLAR_REFERENCE_PRICE_SIZE 8

static unsigned
parse_iexequities_deep_collar_reference_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_collar_reference_price, tvb, offset, IEXEQUITIES_DEEP_COLLAR_REFERENCE_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_COLLAR_REFERENCE_PRICE_SIZE;
}

/* Detail */
#define IEXEQUITIES_DEEP_DETAIL_SIZE 1

static const value_string iexequities_deep_detail_vals[] = {
    { ' ', "No Price Test In Place" },
    { 'A', "Short Sale Price Test Restriction In Effect Due To An Intraday Price Drop In The Security" },
    { 'C', "Short Sale Price Test Restriction Remains In Effect From Prior Day" },
    { 'D', "Short Sale Price Test Restriction Deactivated" },
    { 'N', "Not Available" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deep_detail(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_detail, tvb, offset, IEXEQUITIES_DEEP_DETAIL_SIZE, ENC_ASCII);

    return offset + IEXEQUITIES_DEEP_DETAIL_SIZE;
}

/* Event Flags */
#define IEXEQUITIES_DEEP_EVENT_FLAGS_SIZE 1

static const value_string iexequities_deep_event_flags_vals[] = {
    { 0, "Order Book Is Processing An Event" },
    { 1, "Event Processing Complete" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deep_event_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_event_flags, tvb, offset, IEXEQUITIES_DEEP_EVENT_FLAGS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_EVENT_FLAGS_SIZE;
}

/* Extension Number */
#define IEXEQUITIES_DEEP_EXTENSION_NUMBER_SIZE 1

static unsigned
parse_iexequities_deep_extension_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_extension_number, tvb, offset, IEXEQUITIES_DEEP_EXTENSION_NUMBER_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_EXTENSION_NUMBER_SIZE;
}

/* First Message Sequence Number */
#define IEXEQUITIES_DEEP_FIRST_MESSAGE_SEQUENCE_NUMBER_SIZE 8

static unsigned
parse_iexequities_deep_first_message_sequence_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_first_message_sequence_number, tvb, offset, IEXEQUITIES_DEEP_FIRST_MESSAGE_SEQUENCE_NUMBER_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_FIRST_MESSAGE_SEQUENCE_NUMBER_SIZE;
}

/* Imbalance Shares */
#define IEXEQUITIES_DEEP_IMBALANCE_SHARES_SIZE 4

static unsigned
parse_iexequities_deep_imbalance_shares(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_imbalance_shares, tvb, offset, IEXEQUITIES_DEEP_IMBALANCE_SHARES_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_IMBALANCE_SHARES_SIZE;
}

/* Imbalance Side */
#define IEXEQUITIES_DEEP_IMBALANCE_SIDE_SIZE 1

static const value_string iexequities_deep_imbalance_side_vals[] = {
    { 'B', "Buy" },
    { 'S', "Sell" },
    { 'N', "None" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deep_imbalance_side(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_imbalance_side, tvb, offset, IEXEQUITIES_DEEP_IMBALANCE_SIDE_SIZE, ENC_ASCII);

    return offset + IEXEQUITIES_DEEP_IMBALANCE_SIDE_SIZE;
}

/* Indicative Clearing Price */
#define IEXEQUITIES_DEEP_INDICATIVE_CLEARING_PRICE_SIZE 8

static unsigned
parse_iexequities_deep_indicative_clearing_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_indicative_clearing_price, tvb, offset, IEXEQUITIES_DEEP_INDICATIVE_CLEARING_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_INDICATIVE_CLEARING_PRICE_SIZE;
}

/* Lower Auction Collar */
#define IEXEQUITIES_DEEP_LOWER_AUCTION_COLLAR_SIZE 8

static unsigned
parse_iexequities_deep_lower_auction_collar(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_lower_auction_collar, tvb, offset, IEXEQUITIES_DEEP_LOWER_AUCTION_COLLAR_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_LOWER_AUCTION_COLLAR_SIZE;
}

/* Luld Tier */
#define IEXEQUITIES_DEEP_LULD_TIER_SIZE 1

static const value_string iexequities_deep_luld_tier_vals[] = {
    { 0, "Not Applicable" },
    { 1, "Tier 1 Nms Stock" },
    { 2, "Tier 2 Nms Stock" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deep_luld_tier(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_luld_tier, tvb, offset, IEXEQUITIES_DEEP_LULD_TIER_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_LULD_TIER_SIZE;
}

/* Message Count values the dispatch switches on */
#define IEXEQUITIES_DEEP_MESSAGE_COUNT_HEARTBEAT 0

/* Message Count */
#define IEXEQUITIES_DEEP_MESSAGE_COUNT_SIZE 2

static unsigned
parse_iexequities_deep_message_count(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_message_count, tvb, offset, IEXEQUITIES_DEEP_MESSAGE_COUNT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_MESSAGE_COUNT_SIZE;
}

/* Message Length */
#define IEXEQUITIES_DEEP_MESSAGE_LENGTH_SIZE 2

static unsigned
parse_iexequities_deep_message_length(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_message_length, tvb, offset, IEXEQUITIES_DEEP_MESSAGE_LENGTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_MESSAGE_LENGTH_SIZE;
}

/* Message Protocol Id */
#define IEXEQUITIES_DEEP_MESSAGE_PROTOCOL_ID_SIZE 2

static const value_string iexequities_deep_message_protocol_id_vals[] = {
    { 32772, "Iex Deep" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deep_message_protocol_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_message_protocol_id, tvb, offset, IEXEQUITIES_DEEP_MESSAGE_PROTOCOL_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_MESSAGE_PROTOCOL_ID_SIZE;
}

/* Message Type values the dispatch switches on */
#define IEXEQUITIES_DEEP_MESSAGE_TYPE_SYSTEM_EVENT                 'S'
#define IEXEQUITIES_DEEP_MESSAGE_TYPE_SECURITY_DIRECTORY           'D'
#define IEXEQUITIES_DEEP_MESSAGE_TYPE_TRADING_STATUS               'H'
#define IEXEQUITIES_DEEP_MESSAGE_TYPE_RETAIL_LIQUIDITY_INDICATOR   'I'
#define IEXEQUITIES_DEEP_MESSAGE_TYPE_OPERATIONAL_HALT_STATUS      'O'
#define IEXEQUITIES_DEEP_MESSAGE_TYPE_SHORT_SALE_PRICE_TEST_STATUS 'P'
#define IEXEQUITIES_DEEP_MESSAGE_TYPE_SECURITY_EVENT               'E'
#define IEXEQUITIES_DEEP_MESSAGE_TYPE_PRICE_LEVEL_BUY_UPDATE       '8'
#define IEXEQUITIES_DEEP_MESSAGE_TYPE_PRICE_LEVEL_SELL_UPDATE      '5'
#define IEXEQUITIES_DEEP_MESSAGE_TYPE_TRADE_REPORT                 'T'
#define IEXEQUITIES_DEEP_MESSAGE_TYPE_OFFICIAL_PRICE               'X'
#define IEXEQUITIES_DEEP_MESSAGE_TYPE_TRADE_BREAK                  'B'
#define IEXEQUITIES_DEEP_MESSAGE_TYPE_AUCTION_INFORMATION          'A'

/* Message Type */
#define IEXEQUITIES_DEEP_MESSAGE_TYPE_SIZE 1

static const value_string iexequities_deep_message_type_vals[] = {
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_SECURITY_DIRECTORY, "Security Directory Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_TRADING_STATUS, "Trading Status Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_RETAIL_LIQUIDITY_INDICATOR, "Retail Liquidity Indicator Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_OPERATIONAL_HALT_STATUS, "Operational Halt Status Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_SHORT_SALE_PRICE_TEST_STATUS, "Short Sale Price Test Status Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_SECURITY_EVENT, "Security Event Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_PRICE_LEVEL_BUY_UPDATE, "Price Level Buy Update Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_PRICE_LEVEL_SELL_UPDATE, "Price Level Sell Update Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_TRADE_REPORT, "Trade Report Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_OFFICIAL_PRICE, "Official Price Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_TRADE_BREAK, "Trade Break Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_AUCTION_INFORMATION, "Auction Information Message" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deep_message_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_message_type, tvb, offset, IEXEQUITIES_DEEP_MESSAGE_TYPE_SIZE, ENC_ASCII);

    return offset + IEXEQUITIES_DEEP_MESSAGE_TYPE_SIZE;
}

/* Official Price */
#define IEXEQUITIES_DEEP_OFFICIAL_PRICE_SIZE 8

static unsigned
parse_iexequities_deep_official_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_official_price, tvb, offset, IEXEQUITIES_DEEP_OFFICIAL_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_OFFICIAL_PRICE_SIZE;
}

/* Operational Halt Status */
#define IEXEQUITIES_DEEP_OPERATIONAL_HALT_STATUS_SIZE 1

static const value_string iexequities_deep_operational_halt_status_vals[] = {
    { 'O', "Iex Specific Operational Trading Halt" },
    { 'N', "Not Operationally Halted On Iex" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deep_operational_halt_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_operational_halt_status, tvb, offset, IEXEQUITIES_DEEP_OPERATIONAL_HALT_STATUS_SIZE, ENC_ASCII);

    return offset + IEXEQUITIES_DEEP_OPERATIONAL_HALT_STATUS_SIZE;
}

/* Paired Shares */
#define IEXEQUITIES_DEEP_PAIRED_SHARES_SIZE 4

static unsigned
parse_iexequities_deep_paired_shares(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_paired_shares, tvb, offset, IEXEQUITIES_DEEP_PAIRED_SHARES_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_PAIRED_SHARES_SIZE;
}

/* Payload Length */
#define IEXEQUITIES_DEEP_PAYLOAD_LENGTH_SIZE 2

static unsigned
parse_iexequities_deep_payload_length(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_payload_length, tvb, offset, IEXEQUITIES_DEEP_PAYLOAD_LENGTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_PAYLOAD_LENGTH_SIZE;
}

/* Price */
#define IEXEQUITIES_DEEP_PRICE_SIZE 8

static unsigned
parse_iexequities_deep_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_price, tvb, offset, IEXEQUITIES_DEEP_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_PRICE_SIZE;
}

/* Price Type */
#define IEXEQUITIES_DEEP_PRICE_TYPE_SIZE 1

static const value_string iexequities_deep_price_type_vals[] = {
    { 'Q', "Iex Official Opening Price" },
    { 'M', "Iex Official Closing Price" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deep_price_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_price_type, tvb, offset, IEXEQUITIES_DEEP_PRICE_TYPE_SIZE, ENC_ASCII);

    return offset + IEXEQUITIES_DEEP_PRICE_TYPE_SIZE;
}

/* Reason */
#define IEXEQUITIES_DEEP_REASON_SIZE 4

static unsigned
parse_iexequities_deep_reason(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    char *text = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, IEXEQUITIES_DEEP_REASON_SIZE, ENC_ASCII);

    /* The spaces filling the field out are no part of the value */
    text = g_strchomp(text);

    proto_tree_add_string(tree, hf_iexequities_deep_reason, tvb, offset, IEXEQUITIES_DEEP_REASON_SIZE, text);

    return offset + IEXEQUITIES_DEEP_REASON_SIZE;
}

/* Reference Price */
#define IEXEQUITIES_DEEP_REFERENCE_PRICE_SIZE 8

static unsigned
parse_iexequities_deep_reference_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_reference_price, tvb, offset, IEXEQUITIES_DEEP_REFERENCE_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_REFERENCE_PRICE_SIZE;
}

/* Reserved */
#define IEXEQUITIES_DEEP_RESERVED_SIZE 1

static unsigned
parse_iexequities_deep_reserved(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    if (iexequities_deep_show_padding) {
        proto_tree_add_item(tree, hf_iexequities_deep_reserved, tvb, offset, IEXEQUITIES_DEEP_RESERVED_SIZE, ENC_NA);
    }

    return offset + IEXEQUITIES_DEEP_RESERVED_SIZE;
}

/* Retail Liquidity Indicator */
#define IEXEQUITIES_DEEP_RETAIL_LIQUIDITY_INDICATOR_SIZE 1

static const value_string iexequities_deep_retail_liquidity_indicator_vals[] = {
    { ' ', "Not Applicable" },
    { 'A', "Buy Interest" },
    { 'B', "Sell Interest" },
    { 'C', "Buy And Sell Interest" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deep_retail_liquidity_indicator(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_retail_liquidity_indicator, tvb, offset, IEXEQUITIES_DEEP_RETAIL_LIQUIDITY_INDICATOR_SIZE, ENC_ASCII);

    return offset + IEXEQUITIES_DEEP_RETAIL_LIQUIDITY_INDICATOR_SIZE;
}

/* Round Lot Size */
#define IEXEQUITIES_DEEP_ROUND_LOT_SIZE_SIZE 4

static unsigned
parse_iexequities_deep_round_lot_size(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_round_lot_size, tvb, offset, IEXEQUITIES_DEEP_ROUND_LOT_SIZE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_ROUND_LOT_SIZE_SIZE;
}

/* Scheduled Auction Time */
#define IEXEQUITIES_DEEP_SCHEDULED_AUCTION_TIME_SIZE 4

static unsigned
parse_iexequities_deep_scheduled_auction_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_scheduled_auction_time, tvb, offset, IEXEQUITIES_DEEP_SCHEDULED_AUCTION_TIME_SIZE, ENC_TIME_SECS | ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_SCHEDULED_AUCTION_TIME_SIZE;
}

/* Security Event */
#define IEXEQUITIES_DEEP_SECURITY_EVENT_SIZE 1

static const value_string iexequities_deep_security_event_vals[] = {
    { 'O', "Opening Process Complete" },
    { 'C', "Closing Process Complete" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deep_security_event(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_security_event, tvb, offset, IEXEQUITIES_DEEP_SECURITY_EVENT_SIZE, ENC_ASCII);

    return offset + IEXEQUITIES_DEEP_SECURITY_EVENT_SIZE;
}

/* Send Time */
#define IEXEQUITIES_DEEP_SEND_TIME_SIZE 8

static unsigned
parse_iexequities_deep_send_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_send_time, tvb, offset, IEXEQUITIES_DEEP_SEND_TIME_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_SEND_TIME_SIZE;
}

/* Session Id */
#define IEXEQUITIES_DEEP_SESSION_ID_SIZE 4

static unsigned
parse_iexequities_deep_session_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_session_id, tvb, offset, IEXEQUITIES_DEEP_SESSION_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_SESSION_ID_SIZE;
}

/* Short Sale Price Test Status */
#define IEXEQUITIES_DEEP_SHORT_SALE_PRICE_TEST_STATUS_SIZE 1

static const value_string iexequities_deep_short_sale_price_test_status_vals[] = {
    { 0, "Not In Effect" },
    { 1, "In Effect" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deep_short_sale_price_test_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_short_sale_price_test_status, tvb, offset, IEXEQUITIES_DEEP_SHORT_SALE_PRICE_TEST_STATUS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_SHORT_SALE_PRICE_TEST_STATUS_SIZE;
}

/* Size */
#define IEXEQUITIES_DEEP_SIZE_SIZE 4

static unsigned
parse_iexequities_deep_size(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_size, tvb, offset, IEXEQUITIES_DEEP_SIZE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_SIZE_SIZE;
}

/* Stream Offset */
#define IEXEQUITIES_DEEP_STREAM_OFFSET_SIZE 8

static unsigned
parse_iexequities_deep_stream_offset(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_stream_offset, tvb, offset, IEXEQUITIES_DEEP_STREAM_OFFSET_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_STREAM_OFFSET_SIZE;
}

/* Symbol */
#define IEXEQUITIES_DEEP_SYMBOL_SIZE 8

static unsigned
parse_iexequities_deep_symbol(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    char *text = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, IEXEQUITIES_DEEP_SYMBOL_SIZE, ENC_ASCII);

    /* The spaces filling the field out are no part of the value */
    text = g_strchomp(text);

    proto_tree_add_string(tree, hf_iexequities_deep_symbol, tvb, offset, IEXEQUITIES_DEEP_SYMBOL_SIZE, text);

    return offset + IEXEQUITIES_DEEP_SYMBOL_SIZE;
}

/* System Event */
#define IEXEQUITIES_DEEP_SYSTEM_EVENT_SIZE 1

static const value_string iexequities_deep_system_event_vals[] = {
    { 'O', "Start Of Messages" },
    { 'S', "Start Of System Hours" },
    { 'R', "Start Of Regular Market Hours" },
    { 'M', "End Of Regular Market Hours" },
    { 'E', "End Of System Hours" },
    { 'C', "End Of Messages" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deep_system_event(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_system_event, tvb, offset, IEXEQUITIES_DEEP_SYSTEM_EVENT_SIZE, ENC_ASCII);

    return offset + IEXEQUITIES_DEEP_SYSTEM_EVENT_SIZE;
}

/* Timestamp */
#define IEXEQUITIES_DEEP_TIMESTAMP_SIZE 8

static unsigned
parse_iexequities_deep_timestamp(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_timestamp, tvb, offset, IEXEQUITIES_DEEP_TIMESTAMP_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_TIMESTAMP_SIZE;
}

/* Trade Id */
#define IEXEQUITIES_DEEP_TRADE_ID_SIZE 8

static unsigned
parse_iexequities_deep_trade_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_trade_id, tvb, offset, IEXEQUITIES_DEEP_TRADE_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_TRADE_ID_SIZE;
}

/* Trading Status */
#define IEXEQUITIES_DEEP_TRADING_STATUS_SIZE 1

static const value_string iexequities_deep_trading_status_vals[] = {
    { 'H', "Trading Halted Across All Us Equity Markets" },
    { 'O', "Trading Halt Released Into An Order Acceptance Period On Iex" },
    { 'P', "Trading Paused And Order Acceptance Period On Iex" },
    { 'T', "Trading On Iex" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deep_trading_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_trading_status, tvb, offset, IEXEQUITIES_DEEP_TRADING_STATUS_SIZE, ENC_ASCII);

    return offset + IEXEQUITIES_DEEP_TRADING_STATUS_SIZE;
}

/* Upper Auction Collar */
#define IEXEQUITIES_DEEP_UPPER_AUCTION_COLLAR_SIZE 8

static unsigned
parse_iexequities_deep_upper_auction_collar(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_upper_auction_collar, tvb, offset, IEXEQUITIES_DEEP_UPPER_AUCTION_COLLAR_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_UPPER_AUCTION_COLLAR_SIZE;
}

/* Version */
#define IEXEQUITIES_DEEP_VERSION_SIZE 1

static const value_string iexequities_deep_version_vals[] = {
    { 1, "Iex Tp" },
    { 0, NULL }
};

static unsigned
parse_iexequities_deep_version(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_iexequities_deep_version, tvb, offset, IEXEQUITIES_DEEP_VERSION_SIZE, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_VERSION_SIZE;
}

/*
 * IexEquities Deep Structs
 */

/* Security Directory Flags */
#define IEXEQUITIES_DEEP_SECURITY_DIRECTORY_FLAGS_SIZE 1

static int * const iexequities_deep_security_directory_flags_fields[] = {
    &hf_iexequities_deep_test_security,
    &hf_iexequities_deep_when_issued,
    &hf_iexequities_deep_etp,
    &hf_iexequities_deep_unused_5,
    NULL
};

static unsigned
parse_iexequities_deep_security_directory_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_iexequities_deep_security_directory_flags,
        ett_iexequities_deep_security_directory_flags, iexequities_deep_security_directory_flags_fields, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_SECURITY_DIRECTORY_FLAGS_SIZE;
}

/* Sale Condition Flags */
#define IEXEQUITIES_DEEP_SALE_CONDITION_FLAGS_SIZE 1

static int * const iexequities_deep_sale_condition_flags_fields[] = {
    &hf_iexequities_deep_intermarket_sweep,
    &hf_iexequities_deep_extended_hours,
    &hf_iexequities_deep_odd_lot,
    &hf_iexequities_deep_trade_through_exempt,
    &hf_iexequities_deep_single_price_cross_trade,
    &hf_iexequities_deep_unused_3,
    NULL
};

static unsigned
parse_iexequities_deep_sale_condition_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_iexequities_deep_sale_condition_flags,
        ett_iexequities_deep_sale_condition_flags, iexequities_deep_sale_condition_flags_fields, ENC_LITTLE_ENDIAN);

    return offset + IEXEQUITIES_DEEP_SALE_CONDITION_FLAGS_SIZE;
}

/* Message and group dissect methods */
static unsigned dissect_iexequities_deep_message_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deep_system_event(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deep_security_directory(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deep_trading_status(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deep_retail_liquidity_indicator(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deep_operational_halt_status(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deep_short_sale_price_test_status(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deep_security_event(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deep_price_level_buy_update(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deep_price_level_sell_update(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deep_trade_report(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deep_official_price(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deep_trade_break(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deep_auction_information(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_iexequities_deep_message_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
static unsigned dissect_iexequities_deep_message_data_v106(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);

/* Message Header */
static unsigned
dissect_iexequities_deep_message_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (iexequities_deep_show_headers) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_iexequities_deep_message_header, &item, "Message Header");
    }

    unsigned start = offset;

    offset = parse_iexequities_deep_message_length(tvb, pinfo, group, offset);
    offset = parse_iexequities_deep_message_type(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* System Event Message */
static unsigned
dissect_iexequities_deep_system_event(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deep_system_event(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_timestamp(tvb, pinfo, tree, offset);

    return offset;
}

/* Security Directory Message */
static unsigned
dissect_iexequities_deep_security_directory(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deep_security_directory_flags(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_symbol(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_round_lot_size(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_adjusted_poc_price(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_luld_tier(tvb, pinfo, tree, offset);

    return offset;
}

/* Trading Status Message */
static unsigned
dissect_iexequities_deep_trading_status(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deep_trading_status(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_symbol(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_reason(tvb, pinfo, tree, offset);

    return offset;
}

/* Retail Liquidity Indicator Message */
static unsigned
dissect_iexequities_deep_retail_liquidity_indicator(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deep_retail_liquidity_indicator(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_symbol(tvb, pinfo, tree, offset);

    return offset;
}

/* Operational Halt Status Message */
static unsigned
dissect_iexequities_deep_operational_halt_status(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deep_operational_halt_status(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_symbol(tvb, pinfo, tree, offset);

    return offset;
}

/* Short Sale Price Test Status Message */
static unsigned
dissect_iexequities_deep_short_sale_price_test_status(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deep_short_sale_price_test_status(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_symbol(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_detail(tvb, pinfo, tree, offset);

    return offset;
}

/* Security Event Message */
static unsigned
dissect_iexequities_deep_security_event(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deep_security_event(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_symbol(tvb, pinfo, tree, offset);

    return offset;
}

/* Price Level Buy Update Message */
static unsigned
dissect_iexequities_deep_price_level_buy_update(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deep_event_flags(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_symbol(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_size(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Price Level Sell Update Message */
static unsigned
dissect_iexequities_deep_price_level_sell_update(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deep_event_flags(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_symbol(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_size(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Report Message */
static unsigned
dissect_iexequities_deep_trade_report(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deep_sale_condition_flags(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_symbol(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_size(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_price(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_trade_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Official Price Message */
static unsigned
dissect_iexequities_deep_official_price(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deep_price_type(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_symbol(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_official_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Break Message */
static unsigned
dissect_iexequities_deep_trade_break(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deep_sale_condition_flags(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_symbol(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_size(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_price(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_trade_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Auction Information Message */
static unsigned
dissect_iexequities_deep_auction_information(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_iexequities_deep_auction_type(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_timestamp(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_symbol(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_paired_shares(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_reference_price(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_indicative_clearing_price(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_imbalance_shares(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_imbalance_side(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_extension_number(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_scheduled_auction_time(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_auction_book_clearing_price(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_collar_reference_price(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_lower_auction_collar(tvb, pinfo, tree, offset);
    offset = parse_iexequities_deep_upper_auction_collar(tvb, pinfo, tree, offset);

    return offset;
}

/*
 * IexEquities Deep Parse Trees, a dispatch per distinct branch definition
 */

static const value_string iexequities_deep_messages[] = {
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_SECURITY_DIRECTORY, "Security Directory Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_TRADING_STATUS, "Trading Status Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_RETAIL_LIQUIDITY_INDICATOR, "Retail Liquidity Indicator Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_OPERATIONAL_HALT_STATUS, "Operational Halt Status Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_SHORT_SALE_PRICE_TEST_STATUS, "Short Sale Price Test Status Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_SECURITY_EVENT, "Security Event Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_PRICE_LEVEL_BUY_UPDATE, "Price Level Buy Update Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_PRICE_LEVEL_SELL_UPDATE, "Price Level Sell Update Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_TRADE_REPORT, "Trade Report Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_OFFICIAL_PRICE, "Official Price Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_TRADE_BREAK, "Trade Break Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_AUCTION_INFORMATION, "Auction Information Message" },
    { 0, NULL }
};

/* Message Data: dispatch on message_type */
static unsigned
dissect_iexequities_deep_message_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type)
{
    switch (message_type) {
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_iexequities_deep_system_event(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_SECURITY_DIRECTORY:
        return dissect_iexequities_deep_security_directory(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_TRADING_STATUS:
        return dissect_iexequities_deep_trading_status(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_RETAIL_LIQUIDITY_INDICATOR:
        return dissect_iexequities_deep_retail_liquidity_indicator(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_OPERATIONAL_HALT_STATUS:
        return dissect_iexequities_deep_operational_halt_status(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_SHORT_SALE_PRICE_TEST_STATUS:
        return dissect_iexequities_deep_short_sale_price_test_status(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_SECURITY_EVENT:
        return dissect_iexequities_deep_security_event(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_PRICE_LEVEL_BUY_UPDATE:
        return dissect_iexequities_deep_price_level_buy_update(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_PRICE_LEVEL_SELL_UPDATE:
        return dissect_iexequities_deep_price_level_sell_update(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_TRADE_REPORT:
        return dissect_iexequities_deep_trade_report(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_OFFICIAL_PRICE:
        return dissect_iexequities_deep_official_price(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_TRADE_BREAK:
        return dissect_iexequities_deep_trade_break(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_AUCTION_INFORMATION:
        return dissect_iexequities_deep_auction_information(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string iexequities_deep_messages_v106[] = {
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_SECURITY_DIRECTORY, "Security Directory Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_TRADING_STATUS, "Trading Status Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_OPERATIONAL_HALT_STATUS, "Operational Halt Status Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_SHORT_SALE_PRICE_TEST_STATUS, "Short Sale Price Test Status Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_SECURITY_EVENT, "Security Event Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_PRICE_LEVEL_BUY_UPDATE, "Price Level Buy Update Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_PRICE_LEVEL_SELL_UPDATE, "Price Level Sell Update Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_TRADE_REPORT, "Trade Report Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_OFFICIAL_PRICE, "Official Price Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_TRADE_BREAK, "Trade Break Message" },
    { IEXEQUITIES_DEEP_MESSAGE_TYPE_AUCTION_INFORMATION, "Auction Information Message" },
    { 0, NULL }
};

/* Message Data: dispatch on message_type */
static unsigned
dissect_iexequities_deep_message_data_v106(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type)
{
    switch (message_type) {
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_iexequities_deep_system_event(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_SECURITY_DIRECTORY:
        return dissect_iexequities_deep_security_directory(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_TRADING_STATUS:
        return dissect_iexequities_deep_trading_status(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_OPERATIONAL_HALT_STATUS:
        return dissect_iexequities_deep_operational_halt_status(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_SHORT_SALE_PRICE_TEST_STATUS:
        return dissect_iexequities_deep_short_sale_price_test_status(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_SECURITY_EVENT:
        return dissect_iexequities_deep_security_event(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_PRICE_LEVEL_BUY_UPDATE:
        return dissect_iexequities_deep_price_level_buy_update(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_PRICE_LEVEL_SELL_UPDATE:
        return dissect_iexequities_deep_price_level_sell_update(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_TRADE_REPORT:
        return dissect_iexequities_deep_trade_report(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_OFFICIAL_PRICE:
        return dissect_iexequities_deep_official_price(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_TRADE_BREAK:
        return dissect_iexequities_deep_trade_break(tvb, pinfo, tree, offset);
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_AUCTION_INFORMATION:
        return dissect_iexequities_deep_auction_information(tvb, pinfo, tree, offset);
    }

    return offset;
}

/* Show preference of the dispatched message */
static bool
iexequities_deep_show(uint32_t message_type)
{
    switch (message_type) {
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_SYSTEM_EVENT:
        return iexequities_deep_show_application_messages;
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_SECURITY_DIRECTORY:
        return iexequities_deep_show_application_messages;
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_TRADING_STATUS:
        return iexequities_deep_show_application_messages;
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_RETAIL_LIQUIDITY_INDICATOR:
        return iexequities_deep_show_application_messages;
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_OPERATIONAL_HALT_STATUS:
        return iexequities_deep_show_application_messages;
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_SHORT_SALE_PRICE_TEST_STATUS:
        return iexequities_deep_show_application_messages;
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_SECURITY_EVENT:
        return iexequities_deep_show_application_messages;
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_PRICE_LEVEL_BUY_UPDATE:
        return iexequities_deep_show_application_messages;
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_PRICE_LEVEL_SELL_UPDATE:
        return iexequities_deep_show_application_messages;
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_TRADE_REPORT:
        return iexequities_deep_show_application_messages;
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_OFFICIAL_PRICE:
        return iexequities_deep_show_application_messages;
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_TRADE_BREAK:
        return iexequities_deep_show_application_messages;
    case IEXEQUITIES_DEEP_MESSAGE_TYPE_AUCTION_INFORMATION:
        return iexequities_deep_show_application_messages;
    }

    return true;
}

typedef struct iexequities_deep_parse iexequities_deep_parse;

struct iexequities_deep_parse {
    const value_string *messages;
    unsigned (*dissect)(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
};

static const iexequities_deep_parse iexequities_deep_parse_v108 = { iexequities_deep_messages, dissect_iexequities_deep_message_data };
static const iexequities_deep_parse iexequities_deep_parse_v106 = { iexequities_deep_messages_v106, dissect_iexequities_deep_message_data_v106 };

/* Parse tree of the selected version */
static const iexequities_deep_parse *
iexequities_deep_parse_for(int version)
{
    switch (version) {
    case IEXEQUITIES_DEEP_VERSION_1_06:
        return &iexequities_deep_parse_v106;
    default:
        return &iexequities_deep_parse_v108;
    }
}

/* Iextp Header */
static unsigned
dissect_iexequities_deep_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_tree *header = proto_tree_add_subtree(tree, tvb, offset, IEXEQUITIES_DEEP_HEADER_SIZE,
        ett_iexequities_deep_header, NULL, "Iextp Header");

    offset = parse_iexequities_deep_version(tvb, pinfo, header, offset);
    offset = parse_iexequities_deep_reserved(tvb, pinfo, header, offset);
    offset = parse_iexequities_deep_message_protocol_id(tvb, pinfo, header, offset);
    offset = parse_iexequities_deep_channel_id(tvb, pinfo, header, offset);
    offset = parse_iexequities_deep_session_id(tvb, pinfo, header, offset);
    offset = parse_iexequities_deep_payload_length(tvb, pinfo, header, offset);
    offset = parse_iexequities_deep_message_count(tvb, pinfo, header, offset);
    offset = parse_iexequities_deep_stream_offset(tvb, pinfo, header, offset);
    offset = parse_iexequities_deep_first_message_sequence_number(tvb, pinfo, header, offset);
    offset = parse_iexequities_deep_send_time(tvb, pinfo, header, offset);

    return offset;
}

/* IexEquities Deep message size adjusts the declared length */
#define IEXEQUITIES_DEEP_MESSAGE_ADJUSTMENT 2

/* One length prefixed message, returns the consumed size */
static unsigned
dissect_iexequities_deep_message(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const iexequities_deep_parse *parse)
{
    uint32_t message_length = tvb_get_letohs(tvb, offset);
    uint32_t message_type = tvb_get_uint8(tvb, offset + 2);

    const char *name = val_to_str(pinfo->pool, message_type, parse->messages, "Unknown (%u)");

    proto_tree *message = tree;

    if (iexequities_deep_show(message_type)) {
        message = proto_tree_add_subtree(tree, tvb, offset, message_length + IEXEQUITIES_DEEP_MESSAGE_ADJUSTMENT, ett_iexequities_deep_message, NULL, name);
    }

    unsigned position = offset;

    position = dissect_iexequities_deep_message_header(tvb, pinfo, message, position);

    position = parse->dissect(tvb, pinfo, message, position, message_type);

    /* The parsed fields must account for the declared length exactly */
    if (position != offset + message_length + IEXEQUITIES_DEEP_MESSAGE_ADJUSTMENT) {
        expert_add_info(pinfo, message, &ei_iexequities_deep_length);
    }

    /* A message of no length would be read again from the same place: the packet ends here */
    if (message_length + IEXEQUITIES_DEEP_MESSAGE_ADJUSTMENT == 0) {
        return tvb_reported_length(tvb) - offset;
    }

    return message_length + IEXEQUITIES_DEEP_MESSAGE_ADJUSTMENT;
}

/* Counted messages, returns the position after the last message */
static unsigned
dissect_iexequities_deep_messages(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t count, const iexequities_deep_parse *parse)
{
    for (uint32_t index = 0; index < count; index++) {
        offset += dissect_iexequities_deep_message(tvb, pinfo, tree, offset, parse);
    }

    return offset;
}

/* Packet: header then counted messages */
static int
dissect_iexequities_deep(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    col_set_str(pinfo->cinfo, COL_PROTOCOL, "IEXEQUITIES/DEEP");
    col_clear(pinfo->cinfo, COL_INFO);

    proto_item *item = proto_tree_add_item(tree, proto_iexequities_deep, tvb, 0, -1, ENC_NA);
    proto_tree *packet = proto_item_add_subtree(item, ett_iexequities_deep);

    const iexequities_deep_endpoint *endpoint = iexequities_deep_endpoint_of(pinfo);

    uint32_t count = tvb_get_letohs(tvb, 14);
    uint64_t seconds = tvb_get_letoh64(tvb, 32) / UINT64_C(1000000000);
    int version = iexequities_deep_version(seconds, iexequities_deep_environment(endpoint));

    proto_item_append_text(item, " %s", iexequities_deep_version_name(version));

    if (endpoint != NULL) {
        proto_item_append_text(item, ", %s", endpoint->name);
    }

    const iexequities_deep_parse *parse = iexequities_deep_parse_for(version);
    unsigned position = dissect_iexequities_deep_header(tvb, pinfo, packet, 0);

    if (count == IEXEQUITIES_DEEP_MESSAGE_COUNT_HEARTBEAT) {
        col_append_sep_str(pinfo->cinfo, COL_INFO, ", ", "Heartbeat");
        return tvb_captured_length(tvb);
    }

    col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u IEXTP %s", count, plurality(count, "Message", "Messages"));

    position = dissect_iexequities_deep_messages(tvb, pinfo, packet, position, count, parse);

    return (int)position;
}

/* The fewest bytes any frame of the protocol holds, a header without messages */
#define IEXEQUITIES_DEEP_MINIMUM_SIZE 40

/* Version: Iex Tp */
static bool
iexequities_deep_heur_identifier(tvbuff_t *tvb)
{
    return tvb_get_uint8(tvb, 0) == 0x01;
}

/* Message Protocol Id: Iex Deep */
static bool
iexequities_deep_heur_identifier_message_protocol_id(tvbuff_t *tvb)
{
    return tvb_get_letohs(tvb, 2) == 0x8004;
}

/* The declared payload length accounts for the datagram exactly */
static bool
iexequities_deep_heur_payload(tvbuff_t *tvb)
{
    return (unsigned)(IEXEQUITIES_DEEP_HEADER_SIZE + tvb_get_letohs(tvb, 12)) == tvb_reported_length(tvb);
}

/* Does the frame pass every test of Packet? */
static bool
iexequities_deep_heur_accepts(tvbuff_t *tvb, packet_info *pinfo _U_)
{
    if (!iexequities_deep_heur_identifier(tvb)) {
        return false;
    }

    if (!iexequities_deep_heur_identifier_message_protocol_id(tvb)) {
        return false;
    }

    if (!iexequities_deep_heur_payload(tvb)) {
        return false;
    }

    return true;
}

/* Recognize the protocol by content */
static bool
dissect_iexequities_deep_heur(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    if (tvb_captured_length(tvb) < IEXEQUITIES_DEEP_MINIMUM_SIZE) {
        return false;
    }

    if (!iexequities_deep_heur_accepts(tvb, pinfo)) {
        return false;
    }

    dissect_iexequities_deep(tvb, pinfo, tree, data);

    return true;
}

/*
 * IexEquities Deep Registration
 */

void
proto_register_iexequities_deep(void)
{
    static hf_register_info hf[] = {

        /* Fields */
        { &hf_iexequities_deep_adjusted_poc_price,
            { "Adjusted Poc Price",
              "iexequities.deep.adjustedpocprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(iexequities_deep_format_decimal_4_64),
              0x0,
              "Corporate action adjusted previous official closing price",
              HFILL } },
        { &hf_iexequities_deep_auction_book_clearing_price,
            { "Auction Book Clearing Price",
              "iexequities.deep.auctionbookclearingprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(iexequities_deep_format_decimal_4_64),
              0x0,
              "Clearing price using orders on the Auction Book",
              HFILL } },
        { &hf_iexequities_deep_auction_type,
            { "Auction Type",
              "iexequities.deep.auctiontype",
              FT_CHAR,
              BASE_HEX,
              VALS(iexequities_deep_auction_type_vals),
              0x0,
              "Auction type identifier",
              HFILL } },
        { &hf_iexequities_deep_channel_id,
            { "Channel Id",
              "iexequities.deep.channelid",
              FT_UINT32,
              BASE_DEC,
              VALS(iexequities_deep_channel_id_vals),
              0x0,
              "Identifies the stream of bytes sequenced messages",
              HFILL } },
        { &hf_iexequities_deep_collar_reference_price,
            { "Collar Reference Price",
              "iexequities.deep.collarreferenceprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(iexequities_deep_format_decimal_4_64),
              0x0,
              "Reference priced used for the auction collar, if any",
              HFILL } },
        { &hf_iexequities_deep_detail,
            { "Detail",
              "iexequities.deep.detail",
              FT_CHAR,
              BASE_HEX,
              VALS(iexequities_deep_detail_vals),
              0x0,
              "Detail of the Reg. SHO short sale price test restriction status",
              HFILL } },
        { &hf_iexequities_deep_event_flags,
            { "Event Flags",
              "iexequities.deep.eventflags",
              FT_UINT8,
              BASE_DEC,
              VALS(iexequities_deep_event_flags_vals),
              0x0,
              "Identifies event processing by the System",
              HFILL } },
        { &hf_iexequities_deep_extension_number,
            { "Extension Number",
              "iexequities.deep.extensionnumber",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0x0,
              "Number of extensions an auction received",
              HFILL } },
        { &hf_iexequities_deep_first_message_sequence_number,
            { "First Message Sequence Number",
              "iexequities.deep.firstmessagesequencenumber",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "Sequence of the first message in the segment",
              HFILL } },
        { &hf_iexequities_deep_imbalance_shares,
            { "Imbalance Shares",
              "iexequities.deep.imbalanceshares",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Number of unpaired shares at the Reference Price using orders on the Auction Book",
              HFILL } },
        { &hf_iexequities_deep_imbalance_side,
            { "Imbalance Side",
              "iexequities.deep.imbalanceside",
              FT_CHAR,
              BASE_HEX,
              VALS(iexequities_deep_imbalance_side_vals),
              0x0,
              "Side of the unpaired shares at the Reference Price using orders on the Auction Book",
              HFILL } },
        { &hf_iexequities_deep_indicative_clearing_price,
            { "Indicative Clearing Price",
              "iexequities.deep.indicativeclearingprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(iexequities_deep_format_decimal_4_64),
              0x0,
              "Clearing price using Eligible Auction Orders",
              HFILL } },
        { &hf_iexequities_deep_lower_auction_collar,
            { "Lower Auction Collar",
              "iexequities.deep.lowerauctioncollar",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(iexequities_deep_format_decimal_4_64),
              0x0,
              "Lower threshold price of the auction collar, if any",
              HFILL } },
        { &hf_iexequities_deep_luld_tier,
            { "Luld Tier",
              "iexequities.deep.luldtier",
              FT_UINT8,
              BASE_DEC,
              VALS(iexequities_deep_luld_tier_vals),
              0x0,
              "Indicates which Limit Up-Limit Down price band calculation parameter is to be used",
              HFILL } },
        { &hf_iexequities_deep_message_count,
            { "Message Count",
              "iexequities.deep.messagecount",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Number of messages in the payload",
              HFILL } },
        { &hf_iexequities_deep_message_length,
            { "Message Length",
              "iexequities.deep.messagelength",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Length of the message",
              HFILL } },
        { &hf_iexequities_deep_message_protocol_id,
            { "Message Protocol Id",
              "iexequities.deep.messageprotocolid",
              FT_UINT16,
              BASE_DEC,
              VALS(iexequities_deep_message_protocol_id_vals),
              0x0,
              "Unique identifier of the higher layer protocol",
              HFILL } },
        { &hf_iexequities_deep_message_type,
            { "Message Type",
              "iexequities.deep.messagetype",
              FT_CHAR,
              BASE_HEX,
              VALS(iexequities_deep_message_type_vals),
              0x0,
              "Code identifying this message type",
              HFILL } },
        { &hf_iexequities_deep_official_price,
            { "Official Price",
              "iexequities.deep.officialprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(iexequities_deep_format_decimal_4_64),
              0x0,
              "Official opening or closing price, as specified",
              HFILL } },
        { &hf_iexequities_deep_operational_halt_status,
            { "Operational Halt Status",
              "iexequities.deep.operationalhaltstatus",
              FT_CHAR,
              BASE_HEX,
              VALS(iexequities_deep_operational_halt_status_vals),
              0x0,
              "Operational halt status identifier",
              HFILL } },
        { &hf_iexequities_deep_paired_shares,
            { "Paired Shares",
              "iexequities.deep.pairedshares",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Number of shares paired at the Reference Price using orders on the Auction Book",
              HFILL } },
        { &hf_iexequities_deep_payload_length,
            { "Payload Length",
              "iexequities.deep.payloadlength",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Byte length of the payload",
              HFILL } },
        { &hf_iexequities_deep_price,
            { "Price",
              "iexequities.deep.price",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(iexequities_deep_format_decimal_4_64),
              0x0,
              "Price level to add/update in the IEX Order Book",
              HFILL } },
        { &hf_iexequities_deep_price_type,
            { "Price Type",
              "iexequities.deep.pricetype",
              FT_CHAR,
              BASE_HEX,
              VALS(iexequities_deep_price_type_vals),
              0x0,
              "Price type identifier",
              HFILL } },
        { &hf_iexequities_deep_reason,
            { "Reason",
              "iexequities.deep.reason",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Reason for the trading status change",
              HFILL } },
        { &hf_iexequities_deep_reference_price,
            { "Reference Price",
              "iexequities.deep.referenceprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(iexequities_deep_format_decimal_4_64),
              0x0,
              "Clearing price at or within the Reference Price Range using orders on the Auction Book",
              HFILL } },
        { &hf_iexequities_deep_reserved,
            { "Reserved",
              "iexequities.deep.reserved",
              FT_BYTES,
              BASE_NONE,
              NULL,
              0x0,
              "Reserved byte",
              HFILL } },
        { &hf_iexequities_deep_retail_liquidity_indicator,
            { "Retail Liquidity Indicator",
              "iexequities.deep.retailliquidityindicator",
              FT_CHAR,
              BASE_HEX,
              VALS(iexequities_deep_retail_liquidity_indicator_vals),
              0x0,
              "Retail Liquidity Indicator identifier",
              HFILL } },
        { &hf_iexequities_deep_round_lot_size,
            { "Round Lot Size",
              "iexequities.deep.roundlotsize",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Number of shares that represent a round lot",
              HFILL } },
        { &hf_iexequities_deep_scheduled_auction_time,
            { "Scheduled Auction Time",
              "iexequities.deep.scheduledauctiontime",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "Projected time of the auction match",
              HFILL } },
        { &hf_iexequities_deep_security_event,
            { "Security Event",
              "iexequities.deep.securityevent",
              FT_CHAR,
              BASE_HEX,
              VALS(iexequities_deep_security_event_vals),
              0x0,
              "Security event identifier",
              HFILL } },
        { &hf_iexequities_deep_send_time,
            { "Send Time",
              "iexequities.deep.sendtime",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "Send time of segment",
              HFILL } },
        { &hf_iexequities_deep_session_id,
            { "Session Id",
              "iexequities.deep.sessionid",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Identifies the session",
              HFILL } },
        { &hf_iexequities_deep_short_sale_price_test_status,
            { "Short Sale Price Test Status",
              "iexequities.deep.shortsalepriceteststatus",
              FT_UINT8,
              BASE_DEC,
              VALS(iexequities_deep_short_sale_price_test_status_vals),
              0x0,
              "Reg. SHO short sale price test restriction status",
              HFILL } },
        { &hf_iexequities_deep_size,
            { "Size",
              "iexequities.deep.size",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Aggregate quoted size",
              HFILL } },
        { &hf_iexequities_deep_stream_offset,
            { "Stream Offset",
              "iexequities.deep.streamoffset",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "Byte offset of the data stream",
              HFILL } },
        { &hf_iexequities_deep_symbol,
            { "Symbol",
              "iexequities.deep.symbol",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Security identifier",
              HFILL } },
        { &hf_iexequities_deep_system_event,
            { "System Event",
              "iexequities.deep.systemevent",
              FT_CHAR,
              BASE_HEX,
              VALS(iexequities_deep_system_event_vals),
              0x0,
              "System event identifier",
              HFILL } },
        { &hf_iexequities_deep_timestamp,
            { "Timestamp",
              "iexequities.deep.timestamp",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "Time stamp of the system event",
              HFILL } },
        { &hf_iexequities_deep_trade_id,
            { "Trade Id",
              "iexequities.deep.tradeid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "IEX Generated Identifier. Trade ID is also",
              HFILL } },
        { &hf_iexequities_deep_trading_status,
            { "Trading Status",
              "iexequities.deep.tradingstatus",
              FT_CHAR,
              BASE_HEX,
              VALS(iexequities_deep_trading_status_vals),
              0x0,
              "Trading status identifier",
              HFILL } },
        { &hf_iexequities_deep_upper_auction_collar,
            { "Upper Auction Collar",
              "iexequities.deep.upperauctioncollar",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(iexequities_deep_format_decimal_4_64),
              0x0,
              "Upper threshold price of the auction collar, if any",
              HFILL } },
        { &hf_iexequities_deep_version,
            { "Version",
              "iexequities.deep.version",
              FT_UINT8,
              BASE_DEC,
              VALS(iexequities_deep_version_vals),
              0x0,
              "Version of transport specification",
              HFILL } },

        /* Bit Fields */
        { &hf_iexequities_deep_etp,
            { "Etp",
              "iexequities.deep.etp",
              FT_BOOLEAN,
              8,
              NULL,
              0x20,
              "Symbol is an ETP",
              HFILL } },
        { &hf_iexequities_deep_extended_hours,
            { "Extended Hours",
              "iexequities.deep.extendedhours",
              FT_BOOLEAN,
              8,
              NULL,
              0x40,
              "Extended Hours Trade",
              HFILL } },
        { &hf_iexequities_deep_intermarket_sweep,
            { "Intermarket Sweep",
              "iexequities.deep.intermarketsweep",
              FT_BOOLEAN,
              8,
              NULL,
              0x80,
              "Intermarket Sweep Order",
              HFILL } },
        { &hf_iexequities_deep_odd_lot,
            { "Odd Lot",
              "iexequities.deep.oddlot",
              FT_BOOLEAN,
              8,
              NULL,
              0x20,
              NULL,
              HFILL } },
        { &hf_iexequities_deep_single_price_cross_trade,
            { "Single Price Cross Trade",
              "iexequities.deep.singlepricecrosstrade",
              FT_BOOLEAN,
              8,
              NULL,
              0x08,
              "Trade resulting from a single-price cross",
              HFILL } },
        { &hf_iexequities_deep_test_security,
            { "Test Security",
              "iexequities.deep.testsecurity",
              FT_BOOLEAN,
              8,
              NULL,
              0x80,
              "Symbol is a test security",
              HFILL } },
        { &hf_iexequities_deep_trade_through_exempt,
            { "Trade Through Exempt",
              "iexequities.deep.tradethroughexempt",
              FT_BOOLEAN,
              8,
              NULL,
              0x10,
              "Trade is not subject to Rule 611",
              HFILL } },
        { &hf_iexequities_deep_unused_3,
            { "Unused 3",
              "iexequities.deep.unused3",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0x07,
              "Unused",
              HFILL } },
        { &hf_iexequities_deep_unused_5,
            { "Unused 5",
              "iexequities.deep.unused5",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0x1F,
              "Unused",
              HFILL } },
        { &hf_iexequities_deep_when_issued,
            { "When Issued",
              "iexequities.deep.whenissued",
              FT_BOOLEAN,
              8,
              NULL,
              0x40,
              "Symbol is a when issued security",
              HFILL } },

        /* Bitfields */
        { &hf_iexequities_deep_security_directory_flags,
            { "Security Directory Flags",
              "iexequities.deep.securitydirectoryflags",
              FT_UINT8,
              BASE_HEX,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_iexequities_deep_sale_condition_flags,
            { "Sale Condition Flags",
              "iexequities.deep.saleconditionflags",
              FT_UINT8,
              BASE_HEX,
              NULL,
              0x0,
              NULL,
              HFILL } },
    };

    static int *ett[] = {
        &ett_iexequities_deep,
        &ett_iexequities_deep_header,
        &ett_iexequities_deep_message,
        &ett_iexequities_deep_security_directory_flags,
        &ett_iexequities_deep_sale_condition_flags,
        &ett_iexequities_deep_message_header,
    };

    static ei_register_info ei[] = {
        { &ei_iexequities_deep_length,
            { "iexequities.deep.length.invalid",
              PI_MALFORMED,
              PI_ERROR,
              "Message length does not account for the parsed fields",
              EXPFILL } },
    };

    proto_iexequities_deep = proto_register_protocol("IEX DEEP", "IEXEQUITIES/DEEP", "iexequities.deep");

    proto_register_field_array(proto_iexequities_deep, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    expert_module_t *expert_iexequities_deep = expert_register_protocol(proto_iexequities_deep);
    expert_register_field_array(expert_iexequities_deep, ei, array_length(ei));

    module_t *preferences = prefs_register_protocol(proto_iexequities_deep, NULL);

    prefs_register_enum_preference(
        preferences,
        "version",
        "Protocol version",
        "Version used when dissecting, Automatic selects by the packet send time",
        &iexequities_deep_pref_version,
        iexequities_deep_pref_version_vals,
        false);

    prefs_register_enum_preference(
        preferences,
        "environment",
        "Environment",
        "Environment the capture was taken in, Automatic resolves it from the destination endpoint",
        &iexequities_deep_pref_environment,
        iexequities_deep_environment_vals,
        false);

    prefs_register_bool_preference(
        preferences,
        "show.headers",
        "Show Headers",
        "Show Headers in the protocol tree",
        &iexequities_deep_show_headers);

    prefs_register_bool_preference(
        preferences,
        "show.applicationmessages",
        "Show Application Messages",
        "Show Application Messages in the protocol tree",
        &iexequities_deep_show_application_messages);

    prefs_register_bool_preference(
        preferences,
        "show.padding",
        "Show Padding",
        "Show padding bytes in the protocol tree",
        &iexequities_deep_show_padding);

    prefs_register_uint_preference(
        preferences,
        "decimal.places",
        "Decimal places",
        "Decimal places shown for scaled fields, the default is the full wire precision",
        10,
        &iexequities_deep_pref_decimal_places);

    prefs_register_bool_preference(
        preferences,
        "show.indexes",
        "Show Indexes",
        "Number the entries of a repeating group in the protocol tree",
        &iexequities_deep_pref_show_indexes);

    iexequities_deep_handle = register_dissector("iexequities.deep", dissect_iexequities_deep, proto_iexequities_deep);
}

void
proto_reg_handoff_iexequities_deep(void)
{
    heur_dissector_add("udp", dissect_iexequities_deep_heur, "IEX DEEP over UDP",
        "iexequities_deep_udp", proto_iexequities_deep, HEURISTIC_ENABLE);

    dissector_add_for_decode_as("udp.port", iexequities_deep_handle);
}
