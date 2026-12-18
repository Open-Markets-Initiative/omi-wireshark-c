/* packet-deribit-marketdataapi.c
 * Deribit MarketDataApi Wireshark Dissector
 *
 * Protocol:
 *   Organization: Coinbase
 *   Selection: automatic by send time, or forced by preference
 *   Versions:
 *     Version  Publication
 *     1.0      Wednesday, May 6, 2026
 *     0.1      Friday, September 5, 2025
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
#include <math.h>

#include <epan/packet.h>
#include <epan/expert.h>
#include <epan/prefs.h>
#include <wsutil/array.h>
#include <wsutil/str_util.h>

void proto_register_deribit_marketdataapi(void);
void proto_reg_handoff_deribit_marketdataapi(void);

static dissector_handle_t deribit_marketdataapi_handle;

static int proto_deribit_marketdataapi;

/*
 * Deribit MarketDataApi Header
 */

#define DERIBIT_MARKETDATAAPI_HEADER_SIZE 24 /* Packet Header */

/*
 * Deribit MarketDataApi Field Handles
 */

static int hf_deribit_marketdataapi_active_instrument_count;
static int hf_deribit_marketdataapi_base_currency;
static int hf_deribit_marketdataapi_base_increment;
static int hf_deribit_marketdataapi_begin_seq_num;
static int hf_deribit_marketdataapi_block_length;
static int hf_deribit_marketdataapi_block_rfq_id;
static int hf_deribit_marketdataapi_block_trade_id;
static int hf_deribit_marketdataapi_channel_id;
static int hf_deribit_marketdataapi_creation_time;
static int hf_deribit_marketdataapi_current_funding;
static int hf_deribit_marketdataapi_day_of_month;
static int hf_deribit_marketdataapi_deepest_price;
static int hf_deribit_marketdataapi_delivery_price;
static int hf_deribit_marketdataapi_details;
static int hf_deribit_marketdataapi_end_of_transaction;
static int hf_deribit_marketdataapi_estimated_delivery_price;
static int hf_deribit_marketdataapi_execution_timestamp;
static int hf_deribit_marketdataapi_expiry_time;
static int hf_deribit_marketdataapi_fill_price;
static int hf_deribit_marketdataapi_fill_qty_mantissa;
static int hf_deribit_marketdataapi_flags;
static int hf_deribit_marketdataapi_flags_v01;
static int hf_deribit_marketdataapi_funding_8h;
static int hf_deribit_marketdataapi_implied_volatility;
static int hf_deribit_marketdataapi_increment_seq_num;
static int hf_deribit_marketdataapi_incremental_seq_num;
static int hf_deribit_marketdataapi_incremental_timestamp;
static int hf_deribit_marketdataapi_incremental_update;
static int hf_deribit_marketdataapi_index_id;
static int hf_deribit_marketdataapi_index_price;
static int hf_deribit_marketdataapi_instrument_id;
static int hf_deribit_marketdataapi_is_liquidation;
static int hf_deribit_marketdataapi_is_perpetual;
static int hf_deribit_marketdataapi_is_put_option;
static int hf_deribit_marketdataapi_is_reversed;
static int hf_deribit_marketdataapi_is_sell;
static int hf_deribit_marketdataapi_large_tick_size;
static int hf_deribit_marketdataapi_large_tick_size_0;
static int hf_deribit_marketdataapi_large_tick_size_1;
static int hf_deribit_marketdataapi_large_tick_threshold_0;
static int hf_deribit_marketdataapi_large_tick_threshold_1;
static int hf_deribit_marketdataapi_leg_instrument_id;
static int hf_deribit_marketdataapi_maker_flags;
static int hf_deribit_marketdataapi_maker_flags_v01;
static int hf_deribit_marketdataapi_maker_order_id;
static int hf_deribit_marketdataapi_mark_price;
static int hf_deribit_marketdataapi_match_id;
static int hf_deribit_marketdataapi_max_buy_price;
static int hf_deribit_marketdataapi_message_count;
static int hf_deribit_marketdataapi_message_count_short;
static int hf_deribit_marketdataapi_message_flags;
static int hf_deribit_marketdataapi_message_length;
static int hf_deribit_marketdataapi_min_order_quantity;
static int hf_deribit_marketdataapi_min_sell_price;
static int hf_deribit_marketdataapi_month;
static int hf_deribit_marketdataapi_name;
static int hf_deribit_marketdataapi_num_in_group;
static int hf_deribit_marketdataapi_number_of_legs;
static int hf_deribit_marketdataapi_open_interest;
static int hf_deribit_marketdataapi_order_id;
static int hf_deribit_marketdataapi_packet_reserved_bits;
static int hf_deribit_marketdataapi_packet_type;
static int hf_deribit_marketdataapi_padding;
static int hf_deribit_marketdataapi_padding_2;
static int hf_deribit_marketdataapi_price;
static int hf_deribit_marketdataapi_price_asset;
static int hf_deribit_marketdataapi_quantity_asset;
static int hf_deribit_marketdataapi_quantity_exponent;
static int hf_deribit_marketdataapi_quantity_mantissa;
static int hf_deribit_marketdataapi_quote_currency;
static int hf_deribit_marketdataapi_ratio;
static int hf_deribit_marketdataapi_reason;
static int hf_deribit_marketdataapi_reserved_3_to_32;
static int hf_deribit_marketdataapi_reserved_4_to_32;
static int hf_deribit_marketdataapi_reserved_4_to_8;
static int hf_deribit_marketdataapi_reserved_bits;
static int hf_deribit_marketdataapi_retransmit;
static int hf_deribit_marketdataapi_retry_delay_nanos;
static int hf_deribit_marketdataapi_schema_version;
static int hf_deribit_marketdataapi_sending_time;
static int hf_deribit_marketdataapi_seq_num;
static int hf_deribit_marketdataapi_settlement_price;
static int hf_deribit_marketdataapi_snapshot;
static int hf_deribit_marketdataapi_sort_order_id;
static int hf_deribit_marketdataapi_start_of_transaction;
static int hf_deribit_marketdataapi_status;
static int hf_deribit_marketdataapi_strike_price;
static int hf_deribit_marketdataapi_symbol;
static int hf_deribit_marketdataapi_taker_flags;
static int hf_deribit_marketdataapi_taker_flags_v01;
static int hf_deribit_marketdataapi_taker_order_id;
static int hf_deribit_marketdataapi_template_id;
static int hf_deribit_marketdataapi_threshold_price;
static int hf_deribit_marketdataapi_tick_size;
static int hf_deribit_marketdataapi_timestamp;
static int hf_deribit_marketdataapi_total_filled_mantissa;
static int hf_deribit_marketdataapi_trade_count;
static int hf_deribit_marketdataapi_trading_status;
static int hf_deribit_marketdataapi_transact_time;
static int hf_deribit_marketdataapi_type;
static int hf_deribit_marketdataapi_underlying;
static int hf_deribit_marketdataapi_was_delayed;
static int hf_deribit_marketdataapi_week_of_month;
static int hf_deribit_marketdataapi_year;

/*
 * Deribit MarketDataApi Subtrees
 */

static int ett_deribit_marketdataapi;
static int ett_deribit_marketdataapi_header;
static int ett_deribit_marketdataapi_message;
static int ett_deribit_marketdataapi_packet_type;
static int ett_deribit_marketdataapi_message_flags;
static int ett_deribit_marketdataapi_flags;
static int ett_deribit_marketdataapi_taker_flags;
static int ett_deribit_marketdataapi_maker_flags;
static int ett_deribit_marketdataapi_flags_v01;
static int ett_deribit_marketdataapi_taker_flags_v01;
static int ett_deribit_marketdataapi_maker_flags_v01;
static int ett_deribit_marketdataapi_md_message_header;
static int ett_deribit_marketdataapi_instrument_definition_message_large_tick_sizes_groups;
static int ett_deribit_marketdataapi_group_size_encoding;
static int ett_deribit_marketdataapi_instrument_definition_message_large_tick_sizes_group;
static int ett_deribit_marketdataapi_instrument_definition_message_legs_groups;
static int ett_deribit_marketdataapi_instrument_definition_message_legs_group;
static int ett_deribit_marketdataapi_logical_expiry;

/*
 * Deribit MarketDataApi Expert Information
 */

static expert_field ei_deribit_marketdataapi_length;

/*
 * Deribit MarketDataApi Preferences
 */


#define DERIBIT_MARKETDATAAPI_VERSION_AUTOMATIC 0
#define DERIBIT_MARKETDATAAPI_VERSION_1_0     1
#define DERIBIT_MARKETDATAAPI_VERSION_0_1     2

static const enum_val_t deribit_marketdataapi_pref_version_vals[] = {
    { "automatic", "Automatic (by send time)", DERIBIT_MARKETDATAAPI_VERSION_AUTOMATIC },
    { "v1.0", "1.0", DERIBIT_MARKETDATAAPI_VERSION_1_0 },
    { "v0.1", "0.1", DERIBIT_MARKETDATAAPI_VERSION_0_1 },
    { NULL, NULL, 0 }
};

/* The version a frame was read with, for the protocol line */
static const char *
deribit_marketdataapi_version_name(int version)
{
    switch (version) {
    case DERIBIT_MARKETDATAAPI_VERSION_1_0:
        return "1.0";
    case DERIBIT_MARKETDATAAPI_VERSION_0_1:
        return "0.1";
    }

    return "";
}

static int deribit_marketdataapi_pref_version = DERIBIT_MARKETDATAAPI_VERSION_AUTOMATIC;

/* Version effective times, seconds since the unix epoch */
#define DERIBIT_MARKETDATAAPI_EFFECTIVE_1_0 UINT64_C(1778025600) /* 2026-05-06 */

/* Show preferences, one per message and struct */
static bool deribit_marketdataapi_show_headers = true;
static bool deribit_marketdataapi_show_application_messages = true;
static bool deribit_marketdataapi_show_structs = true;

/* Show padding preference */

static bool deribit_marketdataapi_show_padding = false;

/* Decimal places shown, the wire precision by default */

static unsigned deribit_marketdataapi_pref_decimal_places = 9;

/* Entries of a repeating group are numbered */

static bool deribit_marketdataapi_pref_show_indexes = true;

/*
 * Deribit MarketDataApi Methods
 */

/* Select the protocol version, from the preference or the capture
   clock in seconds since the unix epoch, among the versions that
   can have written the schema the frame declares */
static int
deribit_marketdataapi_version(uint64_t seconds)
{
    if (deribit_marketdataapi_pref_version != DERIBIT_MARKETDATAAPI_VERSION_AUTOMATIC) {
        return deribit_marketdataapi_pref_version;
    }

    if (seconds >= DERIBIT_MARKETDATAAPI_EFFECTIVE_1_0) {
        return DERIBIT_MARKETDATAAPI_VERSION_1_0;
    }

    return DERIBIT_MARKETDATAAPI_VERSION_0_1;
}

/* Round the fraction to the preferred decimal places, half away from zero */
static void
deribit_marketdataapi_decimal_places(char *buf)
{
    char *point = strchr(buf, '.');

    if (point == NULL) {
        return;
    }

    unsigned places = deribit_marketdataapi_pref_decimal_places;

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

/* Format an implied 9 decimal place value */
static void
deribit_marketdataapi_format_decimal_9_64(char *buf, uint64_t raw)
{
    int64_t value = (int64_t)raw;
    int64_t units = value / 1000000000;
    int64_t fraction = value % 1000000000;

    if (fraction < 0) {
        fraction = -fraction;
    }

    if (value < 0 && units == 0) {
        snprintf(buf, ITEM_LABEL_LENGTH, "-0.%09" PRId64, fraction);
    }
    else {
        snprintf(buf, ITEM_LABEL_LENGTH, "%" PRId64 ".%09" PRId64, units, fraction);
    }

    deribit_marketdataapi_decimal_places(buf);
}

/* Format an implied 9 decimal place value */
static void
deribit_marketdataapi_format_decimal_9_64_nullable(char *buf, uint64_t raw)
{
    int64_t value = (int64_t)raw;

    if (value == INT64_MIN) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }
    int64_t units = value / 1000000000;
    int64_t fraction = value % 1000000000;

    if (fraction < 0) {
        fraction = -fraction;
    }

    if (value < 0 && units == 0) {
        snprintf(buf, ITEM_LABEL_LENGTH, "-0.%09" PRId64, fraction);
    }
    else {
        snprintf(buf, ITEM_LABEL_LENGTH, "%" PRId64 ".%09" PRId64, units, fraction);
    }

    deribit_marketdataapi_decimal_places(buf);
}

/* Format a nullable floating point number, the label alone for the sentinel */
static void
deribit_marketdataapi_format_nullable_double_nan(char *buf, double raw)
{
    double value = raw;

    if (isnan(value)) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%g", value);
}

/* Format a nullable integer, the label alone for the sentinel */
static void
deribit_marketdataapi_format_nullable_int32_0(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == 0) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%" PRId64, value);
}

/* Format a nullable integer, the label alone for the sentinel */
static void
deribit_marketdataapi_format_nullable_int64_minus9223372036854775808(char *buf, uint64_t raw)
{
    int64_t value = (int64_t)raw;

    if (value == INT64_MIN) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%" PRId64, value);
}

/* Broadcast endpoints from the connectivity model */
typedef struct deribit_marketdataapi_endpoint {
    uint8_t address[4];
    uint16_t port;
    const char *name;
} deribit_marketdataapi_endpoint;

static const deribit_marketdataapi_endpoint deribit_marketdataapi_endpoints[] = {
    { { 224, 0, 12, 192 }, 4230, "Feed Sbe Market Data Snapshot BTC Perpetuals, Futures and Future Spreads Equinix LD4" },
    { { 224, 0, 12, 208 }, 4230, "Feed Sbe Market Data Snapshot BTC Perpetuals, Futures and Future Spreads Equinix LD4" },
    { { 224, 0, 12, 193 }, 4220, "Feed Sbe Market Data Incremental BTC Perpetuals, Futures and Future Spreads Equinix LD4" },
    { { 224, 0, 12, 209 }, 4220, "Feed Sbe Market Data Incremental BTC Perpetuals, Futures and Future Spreads Equinix LD4" },
    { { 224, 0, 12, 224 }, 4230, "Feed Sbe Market Data Snapshot BTC Perpetuals, Futures and Future Spreads Equinix LD4, Testing" },
    { { 224, 0, 12, 225 }, 4220, "Feed Sbe Market Data Incremental BTC Perpetuals, Futures and Future Spreads Equinix LD4, Testing" },
    { { 224, 0, 12, 194 }, 4230, "Feed Sbe Market Data Snapshot BTC Options and Option Combinations Equinix LD4" },
    { { 224, 0, 12, 210 }, 4230, "Feed Sbe Market Data Snapshot BTC Options and Option Combinations Equinix LD4" },
    { { 224, 0, 12, 195 }, 4220, "Feed Sbe Market Data Incremental BTC Options and Option Combinations Equinix LD4" },
    { { 224, 0, 12, 211 }, 4220, "Feed Sbe Market Data Incremental BTC Options and Option Combinations Equinix LD4" },
    { { 224, 0, 12, 226 }, 4230, "Feed Sbe Market Data Snapshot BTC Options and Option Combinations Equinix LD4, Testing" },
    { { 224, 0, 12, 227 }, 4220, "Feed Sbe Market Data Incremental BTC Options and Option Combinations Equinix LD4, Testing" },
    { { 224, 0, 12, 196 }, 4230, "Feed Sbe Market Data Snapshot ETH Perpetuals, Futures and Future Spreads Equinix LD4" },
    { { 224, 0, 12, 212 }, 4230, "Feed Sbe Market Data Snapshot ETH Perpetuals, Futures and Future Spreads Equinix LD4" },
    { { 224, 0, 12, 197 }, 4220, "Feed Sbe Market Data Incremental ETH Perpetuals, Futures and Future Spreads Equinix LD4" },
    { { 224, 0, 12, 213 }, 4220, "Feed Sbe Market Data Incremental ETH Perpetuals, Futures and Future Spreads Equinix LD4" },
    { { 224, 0, 12, 228 }, 4230, "Feed Sbe Market Data Snapshot ETH Perpetuals, Futures and Future Spreads Equinix LD4, Testing" },
    { { 224, 0, 12, 229 }, 4220, "Feed Sbe Market Data Incremental ETH Perpetuals, Futures and Future Spreads Equinix LD4, Testing" },
    { { 224, 0, 12, 198 }, 4230, "Feed Sbe Market Data Snapshot ETH Options and Option Combinations Equinix LD4" },
    { { 224, 0, 12, 214 }, 4230, "Feed Sbe Market Data Snapshot ETH Options and Option Combinations Equinix LD4" },
    { { 224, 0, 12, 199 }, 4220, "Feed Sbe Market Data Incremental ETH Options and Option Combinations Equinix LD4" },
    { { 224, 0, 12, 215 }, 4220, "Feed Sbe Market Data Incremental ETH Options and Option Combinations Equinix LD4" },
    { { 224, 0, 12, 230 }, 4230, "Feed Sbe Market Data Snapshot ETH Options and Option Combinations Equinix LD4, Testing" },
    { { 224, 0, 12, 231 }, 4220, "Feed Sbe Market Data Incremental ETH Options and Option Combinations Equinix LD4, Testing" },
    { { 224, 0, 12, 200 }, 4230, "Feed Sbe Market Data Snapshot Tier 2 Futures, Perpetuals and Future Spreads Equinix LD4" },
    { { 224, 0, 12, 216 }, 4230, "Feed Sbe Market Data Snapshot Tier 2 Futures, Perpetuals and Future Spreads Equinix LD4" },
    { { 224, 0, 12, 201 }, 4220, "Feed Sbe Market Data Incremental Tier 2 Futures, Perpetuals and Future Spreads Equinix LD4" },
    { { 224, 0, 12, 217 }, 4220, "Feed Sbe Market Data Incremental Tier 2 Futures, Perpetuals and Future Spreads Equinix LD4" },
    { { 224, 0, 12, 232 }, 4230, "Feed Sbe Market Data Snapshot Tier 2 Futures, Perpetuals and Future Spreads Equinix LD4, Testing" },
    { { 224, 0, 12, 233 }, 4220, "Feed Sbe Market Data Incremental Tier 2 Futures, Perpetuals and Future Spreads Equinix LD4, Testing" },
    { { 224, 0, 12, 202 }, 4230, "Feed Sbe Market Data Snapshot Tier 2 Options and Option Combinations Equinix LD4" },
    { { 224, 0, 12, 218 }, 4230, "Feed Sbe Market Data Snapshot Tier 2 Options and Option Combinations Equinix LD4" },
    { { 224, 0, 12, 203 }, 4220, "Feed Sbe Market Data Incremental Tier 2 Options and Option Combinations Equinix LD4" },
    { { 224, 0, 12, 219 }, 4220, "Feed Sbe Market Data Incremental Tier 2 Options and Option Combinations Equinix LD4" },
    { { 224, 0, 12, 234 }, 4230, "Feed Sbe Market Data Snapshot Tier 2 Options and Option Combinations Equinix LD4, Testing" },
    { { 224, 0, 12, 235 }, 4220, "Feed Sbe Market Data Incremental Tier 2 Options and Option Combinations Equinix LD4, Testing" },
    { { 224, 0, 12, 204 }, 4230, "Feed Sbe Market Data Snapshot Tier 3 Futures, Perpetuals and Future Spreads Equinix LD4" },
    { { 224, 0, 12, 220 }, 4230, "Feed Sbe Market Data Snapshot Tier 3 Futures, Perpetuals and Future Spreads Equinix LD4" },
    { { 224, 0, 12, 205 }, 4220, "Feed Sbe Market Data Incremental Tier 3 Futures, Perpetuals and Future Spreads Equinix LD4" },
    { { 224, 0, 12, 221 }, 4220, "Feed Sbe Market Data Incremental Tier 3 Futures, Perpetuals and Future Spreads Equinix LD4" },
    { { 224, 0, 12, 236 }, 4230, "Feed Sbe Market Data Snapshot Tier 3 Futures, Perpetuals and Future Spreads Equinix LD4, Testing" },
    { { 224, 0, 12, 237 }, 4220, "Feed Sbe Market Data Incremental Tier 3 Futures, Perpetuals and Future Spreads Equinix LD4, Testing" },
    { { 224, 0, 12, 206 }, 4230, "Feed Sbe Market Data Snapshot RWA and pre-IPO perpetuals Equinix LD4" },
    { { 224, 0, 12, 222 }, 4230, "Feed Sbe Market Data Snapshot RWA and pre-IPO perpetuals Equinix LD4" },
    { { 224, 0, 12, 207 }, 4220, "Feed Sbe Market Data Incremental RWA and pre-IPO perpetuals Equinix LD4" },
    { { 224, 0, 12, 223 }, 4220, "Feed Sbe Market Data Incremental RWA and pre-IPO perpetuals Equinix LD4" },
    { { 224, 0, 12, 238 }, 4230, "Feed Sbe Market Data Snapshot RWA and pre-IPO perpetuals Equinix LD4, Testing" },
    { { 224, 0, 12, 239 }, 4220, "Feed Sbe Market Data Incremental RWA and pre-IPO perpetuals Equinix LD4, Testing" },
};

/* The published endpoint a frame was sent to, NULL for any other destination */
static const deribit_marketdataapi_endpoint *
deribit_marketdataapi_endpoint_of(packet_info *pinfo)
{
    if (pinfo->net_dst.type != AT_IPv4 || pinfo->net_dst.len != 4) {
        return NULL;
    }

    for (size_t index = 0; index < array_length(deribit_marketdataapi_endpoints); index++) {
        const deribit_marketdataapi_endpoint *endpoint = &deribit_marketdataapi_endpoints[index];

        if (pinfo->destport == endpoint->port && memcmp(pinfo->net_dst.data, endpoint->address, 4) == 0) {
            return endpoint;
        }
    }

    return NULL;
}

/*
 * Deribit MarketDataApi Fields
 */

/* Active Instrument Count */
#define DERIBIT_MARKETDATAAPI_ACTIVE_INSTRUMENT_COUNT_SIZE 4

static unsigned
parse_deribit_marketdataapi_active_instrument_count(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_active_instrument_count, tvb, offset, DERIBIT_MARKETDATAAPI_ACTIVE_INSTRUMENT_COUNT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_ACTIVE_INSTRUMENT_COUNT_SIZE;
}

/* Base Currency */
#define DERIBIT_MARKETDATAAPI_BASE_CURRENCY_SIZE 8

static unsigned
parse_deribit_marketdataapi_base_currency(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_base_currency, tvb, offset, DERIBIT_MARKETDATAAPI_BASE_CURRENCY_SIZE, ENC_ASCII);

    return offset + DERIBIT_MARKETDATAAPI_BASE_CURRENCY_SIZE;
}

/* Base Increment */
#define DERIBIT_MARKETDATAAPI_BASE_INCREMENT_SIZE 8

static unsigned
parse_deribit_marketdataapi_base_increment(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_base_increment, tvb, offset, DERIBIT_MARKETDATAAPI_BASE_INCREMENT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_BASE_INCREMENT_SIZE;
}

/* Begin Seq Num */
#define DERIBIT_MARKETDATAAPI_BEGIN_SEQ_NUM_SIZE 8

static unsigned
parse_deribit_marketdataapi_begin_seq_num(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_begin_seq_num, tvb, offset, DERIBIT_MARKETDATAAPI_BEGIN_SEQ_NUM_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_BEGIN_SEQ_NUM_SIZE;
}

/* Block Length */
#define DERIBIT_MARKETDATAAPI_BLOCK_LENGTH_SIZE 2

static unsigned
parse_deribit_marketdataapi_block_length(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_block_length, tvb, offset, DERIBIT_MARKETDATAAPI_BLOCK_LENGTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_BLOCK_LENGTH_SIZE;
}

/* Block Rfq Id */
#define DERIBIT_MARKETDATAAPI_BLOCK_RFQ_ID_SIZE 8

static unsigned
parse_deribit_marketdataapi_block_rfq_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_block_rfq_id, tvb, offset, DERIBIT_MARKETDATAAPI_BLOCK_RFQ_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_BLOCK_RFQ_ID_SIZE;
}

/* Block Trade Id */
#define DERIBIT_MARKETDATAAPI_BLOCK_TRADE_ID_SIZE 8

static unsigned
parse_deribit_marketdataapi_block_trade_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_block_trade_id, tvb, offset, DERIBIT_MARKETDATAAPI_BLOCK_TRADE_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_BLOCK_TRADE_ID_SIZE;
}

/* Channel Id */
#define DERIBIT_MARKETDATAAPI_CHANNEL_ID_SIZE 4

static unsigned
parse_deribit_marketdataapi_channel_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_channel_id, tvb, offset, DERIBIT_MARKETDATAAPI_CHANNEL_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_CHANNEL_ID_SIZE;
}

/* Creation Time */
#define DERIBIT_MARKETDATAAPI_CREATION_TIME_SIZE 8

static unsigned
parse_deribit_marketdataapi_creation_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    if (tvb_get_letoh64(tvb, offset) == 0x8000000000000000) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_deribit_marketdataapi_creation_time, tvb, offset, DERIBIT_MARKETDATAAPI_CREATION_TIME_SIZE, &empty, "%s", "No Value");
    }
    else {
        proto_tree_add_item(tree, hf_deribit_marketdataapi_creation_time, tvb, offset, DERIBIT_MARKETDATAAPI_CREATION_TIME_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);
    }

    return offset + DERIBIT_MARKETDATAAPI_CREATION_TIME_SIZE;
}

/* Current Funding */
#define DERIBIT_MARKETDATAAPI_CURRENT_FUNDING_SIZE 8

static unsigned
parse_deribit_marketdataapi_current_funding(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_current_funding, tvb, offset, DERIBIT_MARKETDATAAPI_CURRENT_FUNDING_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_CURRENT_FUNDING_SIZE;
}

/* Day Of Month */
#define DERIBIT_MARKETDATAAPI_DAY_OF_MONTH_SIZE 2

static unsigned
parse_deribit_marketdataapi_day_of_month(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_day_of_month, tvb, offset, DERIBIT_MARKETDATAAPI_DAY_OF_MONTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_DAY_OF_MONTH_SIZE;
}

/* Deepest Price */
#define DERIBIT_MARKETDATAAPI_DEEPEST_PRICE_SIZE 8

static unsigned
parse_deribit_marketdataapi_deepest_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_deepest_price, tvb, offset, DERIBIT_MARKETDATAAPI_DEEPEST_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_DEEPEST_PRICE_SIZE;
}

/* Delivery Price */
#define DERIBIT_MARKETDATAAPI_DELIVERY_PRICE_SIZE 8

static unsigned
parse_deribit_marketdataapi_delivery_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_delivery_price, tvb, offset, DERIBIT_MARKETDATAAPI_DELIVERY_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_DELIVERY_PRICE_SIZE;
}

/* Details */
#define DERIBIT_MARKETDATAAPI_DETAILS_SIZE 40

static unsigned
parse_deribit_marketdataapi_details(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_details, tvb, offset, DERIBIT_MARKETDATAAPI_DETAILS_SIZE, ENC_ASCII);

    return offset + DERIBIT_MARKETDATAAPI_DETAILS_SIZE;
}

/* Estimated Delivery Price */
#define DERIBIT_MARKETDATAAPI_ESTIMATED_DELIVERY_PRICE_SIZE 8

static unsigned
parse_deribit_marketdataapi_estimated_delivery_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_estimated_delivery_price, tvb, offset, DERIBIT_MARKETDATAAPI_ESTIMATED_DELIVERY_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_ESTIMATED_DELIVERY_PRICE_SIZE;
}

/* Execution Timestamp */
#define DERIBIT_MARKETDATAAPI_EXECUTION_TIMESTAMP_SIZE 8

static unsigned
parse_deribit_marketdataapi_execution_timestamp(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    if (tvb_get_letoh64(tvb, offset) == 0x8000000000000000) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_deribit_marketdataapi_execution_timestamp, tvb, offset, DERIBIT_MARKETDATAAPI_EXECUTION_TIMESTAMP_SIZE, &empty, "%s", "No Value");
    }
    else {
        proto_tree_add_item(tree, hf_deribit_marketdataapi_execution_timestamp, tvb, offset, DERIBIT_MARKETDATAAPI_EXECUTION_TIMESTAMP_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);
    }

    return offset + DERIBIT_MARKETDATAAPI_EXECUTION_TIMESTAMP_SIZE;
}

/* Expiry Time */
#define DERIBIT_MARKETDATAAPI_EXPIRY_TIME_SIZE 8

static unsigned
parse_deribit_marketdataapi_expiry_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    if (tvb_get_letoh64(tvb, offset) == 0x8000000000000000) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_deribit_marketdataapi_expiry_time, tvb, offset, DERIBIT_MARKETDATAAPI_EXPIRY_TIME_SIZE, &empty, "%s", "No Value");
    }
    else {
        proto_tree_add_item(tree, hf_deribit_marketdataapi_expiry_time, tvb, offset, DERIBIT_MARKETDATAAPI_EXPIRY_TIME_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);
    }

    return offset + DERIBIT_MARKETDATAAPI_EXPIRY_TIME_SIZE;
}

/* Fill Price */
#define DERIBIT_MARKETDATAAPI_FILL_PRICE_SIZE 8

static unsigned
parse_deribit_marketdataapi_fill_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_fill_price, tvb, offset, DERIBIT_MARKETDATAAPI_FILL_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_FILL_PRICE_SIZE;
}

/* Fill Qty Mantissa */
#define DERIBIT_MARKETDATAAPI_FILL_QTY_MANTISSA_SIZE 8

static unsigned
parse_deribit_marketdataapi_fill_qty_mantissa(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_fill_qty_mantissa, tvb, offset, DERIBIT_MARKETDATAAPI_FILL_QTY_MANTISSA_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_FILL_QTY_MANTISSA_SIZE;
}

/* Funding 8h */
#define DERIBIT_MARKETDATAAPI_FUNDING_8H_SIZE 8

static unsigned
parse_deribit_marketdataapi_funding_8h(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_funding_8h, tvb, offset, DERIBIT_MARKETDATAAPI_FUNDING_8H_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_FUNDING_8H_SIZE;
}

/* Implied Volatility */
#define DERIBIT_MARKETDATAAPI_IMPLIED_VOLATILITY_SIZE 8

static unsigned
parse_deribit_marketdataapi_implied_volatility(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_implied_volatility, tvb, offset, DERIBIT_MARKETDATAAPI_IMPLIED_VOLATILITY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_IMPLIED_VOLATILITY_SIZE;
}

/* Increment Seq Num */
#define DERIBIT_MARKETDATAAPI_INCREMENT_SEQ_NUM_SIZE 8

static unsigned
parse_deribit_marketdataapi_increment_seq_num(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_increment_seq_num, tvb, offset, DERIBIT_MARKETDATAAPI_INCREMENT_SEQ_NUM_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_INCREMENT_SEQ_NUM_SIZE;
}

/* Incremental Seq Num */
#define DERIBIT_MARKETDATAAPI_INCREMENTAL_SEQ_NUM_SIZE 8

static unsigned
parse_deribit_marketdataapi_incremental_seq_num(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_incremental_seq_num, tvb, offset, DERIBIT_MARKETDATAAPI_INCREMENTAL_SEQ_NUM_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_INCREMENTAL_SEQ_NUM_SIZE;
}

/* Incremental Timestamp */
#define DERIBIT_MARKETDATAAPI_INCREMENTAL_TIMESTAMP_SIZE 8

static unsigned
parse_deribit_marketdataapi_incremental_timestamp(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_incremental_timestamp, tvb, offset, DERIBIT_MARKETDATAAPI_INCREMENTAL_TIMESTAMP_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_INCREMENTAL_TIMESTAMP_SIZE;
}

/* Index Id */
#define DERIBIT_MARKETDATAAPI_INDEX_ID_SIZE 8

static unsigned
parse_deribit_marketdataapi_index_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_index_id, tvb, offset, DERIBIT_MARKETDATAAPI_INDEX_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_INDEX_ID_SIZE;
}

/* Index Price */
#define DERIBIT_MARKETDATAAPI_INDEX_PRICE_SIZE 8

static unsigned
parse_deribit_marketdataapi_index_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_index_price, tvb, offset, DERIBIT_MARKETDATAAPI_INDEX_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_INDEX_PRICE_SIZE;
}

/* Instrument Id */
#define DERIBIT_MARKETDATAAPI_INSTRUMENT_ID_SIZE 8

static unsigned
parse_deribit_marketdataapi_instrument_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_instrument_id, tvb, offset, DERIBIT_MARKETDATAAPI_INSTRUMENT_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_INSTRUMENT_ID_SIZE;
}

/* Large Tick Size */
#define DERIBIT_MARKETDATAAPI_LARGE_TICK_SIZE_SIZE 8

static unsigned
parse_deribit_marketdataapi_large_tick_size(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_large_tick_size, tvb, offset, DERIBIT_MARKETDATAAPI_LARGE_TICK_SIZE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_LARGE_TICK_SIZE_SIZE;
}

/* Large Tick Size 0 */
#define DERIBIT_MARKETDATAAPI_LARGE_TICK_SIZE_0_SIZE 8

static unsigned
parse_deribit_marketdataapi_large_tick_size_0(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_large_tick_size_0, tvb, offset, DERIBIT_MARKETDATAAPI_LARGE_TICK_SIZE_0_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_LARGE_TICK_SIZE_0_SIZE;
}

/* Large Tick Size 1 */
#define DERIBIT_MARKETDATAAPI_LARGE_TICK_SIZE_1_SIZE 8

static unsigned
parse_deribit_marketdataapi_large_tick_size_1(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_large_tick_size_1, tvb, offset, DERIBIT_MARKETDATAAPI_LARGE_TICK_SIZE_1_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_LARGE_TICK_SIZE_1_SIZE;
}

/* Large Tick Threshold 0 */
#define DERIBIT_MARKETDATAAPI_LARGE_TICK_THRESHOLD_0_SIZE 8

static unsigned
parse_deribit_marketdataapi_large_tick_threshold_0(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_large_tick_threshold_0, tvb, offset, DERIBIT_MARKETDATAAPI_LARGE_TICK_THRESHOLD_0_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_LARGE_TICK_THRESHOLD_0_SIZE;
}

/* Large Tick Threshold 1 */
#define DERIBIT_MARKETDATAAPI_LARGE_TICK_THRESHOLD_1_SIZE 8

static unsigned
parse_deribit_marketdataapi_large_tick_threshold_1(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_large_tick_threshold_1, tvb, offset, DERIBIT_MARKETDATAAPI_LARGE_TICK_THRESHOLD_1_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_LARGE_TICK_THRESHOLD_1_SIZE;
}

/* Leg Instrument Id */
#define DERIBIT_MARKETDATAAPI_LEG_INSTRUMENT_ID_SIZE 8

static unsigned
parse_deribit_marketdataapi_leg_instrument_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_leg_instrument_id, tvb, offset, DERIBIT_MARKETDATAAPI_LEG_INSTRUMENT_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_LEG_INSTRUMENT_ID_SIZE;
}

/* Maker Order Id */
#define DERIBIT_MARKETDATAAPI_MAKER_ORDER_ID_SIZE 8

static unsigned
parse_deribit_marketdataapi_maker_order_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_maker_order_id, tvb, offset, DERIBIT_MARKETDATAAPI_MAKER_ORDER_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_MAKER_ORDER_ID_SIZE;
}

/* Mark Price */
#define DERIBIT_MARKETDATAAPI_MARK_PRICE_SIZE 8

static unsigned
parse_deribit_marketdataapi_mark_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_mark_price, tvb, offset, DERIBIT_MARKETDATAAPI_MARK_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_MARK_PRICE_SIZE;
}

/* Match Id */
#define DERIBIT_MARKETDATAAPI_MATCH_ID_SIZE 8

static unsigned
parse_deribit_marketdataapi_match_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_match_id, tvb, offset, DERIBIT_MARKETDATAAPI_MATCH_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_MATCH_ID_SIZE;
}

/* Max Buy Price */
#define DERIBIT_MARKETDATAAPI_MAX_BUY_PRICE_SIZE 8

static unsigned
parse_deribit_marketdataapi_max_buy_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_max_buy_price, tvb, offset, DERIBIT_MARKETDATAAPI_MAX_BUY_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_MAX_BUY_PRICE_SIZE;
}

/* Message Count values the dispatch switches on */
#define DERIBIT_MARKETDATAAPI_MESSAGE_COUNT_EMPTY_PACKET 0

/* Message Count */
#define DERIBIT_MARKETDATAAPI_MESSAGE_COUNT_SIZE 2

static unsigned
parse_deribit_marketdataapi_message_count(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_message_count, tvb, offset, DERIBIT_MARKETDATAAPI_MESSAGE_COUNT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_MESSAGE_COUNT_SIZE;
}

/* Message Count Short */
#define DERIBIT_MARKETDATAAPI_MESSAGE_COUNT_SHORT_SIZE 1

static unsigned
parse_deribit_marketdataapi_message_count_short(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_message_count_short, tvb, offset, DERIBIT_MARKETDATAAPI_MESSAGE_COUNT_SHORT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_MESSAGE_COUNT_SHORT_SIZE;
}

/* Message Length */
#define DERIBIT_MARKETDATAAPI_MESSAGE_LENGTH_SIZE 2

static unsigned
parse_deribit_marketdataapi_message_length(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_message_length, tvb, offset, DERIBIT_MARKETDATAAPI_MESSAGE_LENGTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_MESSAGE_LENGTH_SIZE;
}

/* Min Order Quantity */
#define DERIBIT_MARKETDATAAPI_MIN_ORDER_QUANTITY_SIZE 8

static unsigned
parse_deribit_marketdataapi_min_order_quantity(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_min_order_quantity, tvb, offset, DERIBIT_MARKETDATAAPI_MIN_ORDER_QUANTITY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_MIN_ORDER_QUANTITY_SIZE;
}

/* Min Sell Price */
#define DERIBIT_MARKETDATAAPI_MIN_SELL_PRICE_SIZE 8

static unsigned
parse_deribit_marketdataapi_min_sell_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_min_sell_price, tvb, offset, DERIBIT_MARKETDATAAPI_MIN_SELL_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_MIN_SELL_PRICE_SIZE;
}

/* Month */
#define DERIBIT_MARKETDATAAPI_MONTH_SIZE 2

static unsigned
parse_deribit_marketdataapi_month(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_month, tvb, offset, DERIBIT_MARKETDATAAPI_MONTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_MONTH_SIZE;
}

/* Name */
#define DERIBIT_MARKETDATAAPI_NAME_SIZE 128

static unsigned
parse_deribit_marketdataapi_name(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_name, tvb, offset, DERIBIT_MARKETDATAAPI_NAME_SIZE, ENC_ASCII);

    return offset + DERIBIT_MARKETDATAAPI_NAME_SIZE;
}

/* Num In Group */
#define DERIBIT_MARKETDATAAPI_NUM_IN_GROUP_SIZE 2

static unsigned
parse_deribit_marketdataapi_num_in_group(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_num_in_group, tvb, offset, DERIBIT_MARKETDATAAPI_NUM_IN_GROUP_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_NUM_IN_GROUP_SIZE;
}

/* Number Of Legs */
#define DERIBIT_MARKETDATAAPI_NUMBER_OF_LEGS_SIZE 2

static unsigned
parse_deribit_marketdataapi_number_of_legs(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_number_of_legs, tvb, offset, DERIBIT_MARKETDATAAPI_NUMBER_OF_LEGS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_NUMBER_OF_LEGS_SIZE;
}

/* Open Interest */
#define DERIBIT_MARKETDATAAPI_OPEN_INTEREST_SIZE 8

static unsigned
parse_deribit_marketdataapi_open_interest(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_open_interest, tvb, offset, DERIBIT_MARKETDATAAPI_OPEN_INTEREST_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_OPEN_INTEREST_SIZE;
}

/* Order Id */
#define DERIBIT_MARKETDATAAPI_ORDER_ID_SIZE 8

static unsigned
parse_deribit_marketdataapi_order_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_order_id, tvb, offset, DERIBIT_MARKETDATAAPI_ORDER_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_ORDER_ID_SIZE;
}

/* Padding 2 */
#define DERIBIT_MARKETDATAAPI_PADDING_2_SIZE 2

static unsigned
parse_deribit_marketdataapi_padding_2(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    if (deribit_marketdataapi_show_padding) {
        proto_tree_add_item(tree, hf_deribit_marketdataapi_padding_2, tvb, offset, DERIBIT_MARKETDATAAPI_PADDING_2_SIZE, ENC_NA);
    }

    return offset + DERIBIT_MARKETDATAAPI_PADDING_2_SIZE;
}

/* Price */
#define DERIBIT_MARKETDATAAPI_PRICE_SIZE 8

static unsigned
parse_deribit_marketdataapi_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_price, tvb, offset, DERIBIT_MARKETDATAAPI_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_PRICE_SIZE;
}

/* Price Asset */
#define DERIBIT_MARKETDATAAPI_PRICE_ASSET_SIZE 8

static unsigned
parse_deribit_marketdataapi_price_asset(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_price_asset, tvb, offset, DERIBIT_MARKETDATAAPI_PRICE_ASSET_SIZE, ENC_ASCII);

    return offset + DERIBIT_MARKETDATAAPI_PRICE_ASSET_SIZE;
}

/* Quantity Asset */
#define DERIBIT_MARKETDATAAPI_QUANTITY_ASSET_SIZE 8

static unsigned
parse_deribit_marketdataapi_quantity_asset(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_quantity_asset, tvb, offset, DERIBIT_MARKETDATAAPI_QUANTITY_ASSET_SIZE, ENC_ASCII);

    return offset + DERIBIT_MARKETDATAAPI_QUANTITY_ASSET_SIZE;
}

/* Quantity Exponent */
#define DERIBIT_MARKETDATAAPI_QUANTITY_EXPONENT_SIZE 1

static unsigned
parse_deribit_marketdataapi_quantity_exponent(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_quantity_exponent, tvb, offset, DERIBIT_MARKETDATAAPI_QUANTITY_EXPONENT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_QUANTITY_EXPONENT_SIZE;
}

/* Quantity Mantissa */
#define DERIBIT_MARKETDATAAPI_QUANTITY_MANTISSA_SIZE 8

static unsigned
parse_deribit_marketdataapi_quantity_mantissa(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_quantity_mantissa, tvb, offset, DERIBIT_MARKETDATAAPI_QUANTITY_MANTISSA_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_QUANTITY_MANTISSA_SIZE;
}

/* Quote Currency */
#define DERIBIT_MARKETDATAAPI_QUOTE_CURRENCY_SIZE 8

static unsigned
parse_deribit_marketdataapi_quote_currency(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_quote_currency, tvb, offset, DERIBIT_MARKETDATAAPI_QUOTE_CURRENCY_SIZE, ENC_ASCII);

    return offset + DERIBIT_MARKETDATAAPI_QUOTE_CURRENCY_SIZE;
}

/* Ratio */
#define DERIBIT_MARKETDATAAPI_RATIO_SIZE 1

static unsigned
parse_deribit_marketdataapi_ratio(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_ratio, tvb, offset, DERIBIT_MARKETDATAAPI_RATIO_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_RATIO_SIZE;
}

/* Reason */
#define DERIBIT_MARKETDATAAPI_REASON_SIZE 1

static const value_string deribit_marketdataapi_reason_vals[] = {
    { 1, "Seq Too Low" },
    { 2, "Seq Too High" },
    { 3, "Rate Limit Exceeded" },
    { 4, "Other Error" },
    { 0, NULL }
};

static unsigned
parse_deribit_marketdataapi_reason(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_reason, tvb, offset, DERIBIT_MARKETDATAAPI_REASON_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_REASON_SIZE;
}

/* Retry Delay Nanos */
#define DERIBIT_MARKETDATAAPI_RETRY_DELAY_NANOS_SIZE 8

static unsigned
parse_deribit_marketdataapi_retry_delay_nanos(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_retry_delay_nanos, tvb, offset, DERIBIT_MARKETDATAAPI_RETRY_DELAY_NANOS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_RETRY_DELAY_NANOS_SIZE;
}

/* Schema Version */
#define DERIBIT_MARKETDATAAPI_SCHEMA_VERSION_SIZE 2

static unsigned
parse_deribit_marketdataapi_schema_version(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_schema_version, tvb, offset, DERIBIT_MARKETDATAAPI_SCHEMA_VERSION_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_SCHEMA_VERSION_SIZE;
}

/* Sending Time */
#define DERIBIT_MARKETDATAAPI_SENDING_TIME_SIZE 8

static unsigned
parse_deribit_marketdataapi_sending_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_sending_time, tvb, offset, DERIBIT_MARKETDATAAPI_SENDING_TIME_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_SENDING_TIME_SIZE;
}

/* Seq Num */
#define DERIBIT_MARKETDATAAPI_SEQ_NUM_SIZE 8

static unsigned
parse_deribit_marketdataapi_seq_num(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_seq_num, tvb, offset, DERIBIT_MARKETDATAAPI_SEQ_NUM_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_SEQ_NUM_SIZE;
}

/* Settlement Price */
#define DERIBIT_MARKETDATAAPI_SETTLEMENT_PRICE_SIZE 8

static unsigned
parse_deribit_marketdataapi_settlement_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_settlement_price, tvb, offset, DERIBIT_MARKETDATAAPI_SETTLEMENT_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_SETTLEMENT_PRICE_SIZE;
}

/* Sort Order Id */
#define DERIBIT_MARKETDATAAPI_SORT_ORDER_ID_SIZE 8

static unsigned
parse_deribit_marketdataapi_sort_order_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_sort_order_id, tvb, offset, DERIBIT_MARKETDATAAPI_SORT_ORDER_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_SORT_ORDER_ID_SIZE;
}

/* Status */
#define DERIBIT_MARKETDATAAPI_STATUS_SIZE 1

static const value_string deribit_marketdataapi_status_vals[] = {
    { 0, "Open" },
    { 1, "Inactive" },
    { 2, "Settlement" },
    { 3, "Delivered" },
    { 4, "Locked" },
    { 5, "Halted" },
    { 0, NULL }
};

static unsigned
parse_deribit_marketdataapi_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_status, tvb, offset, DERIBIT_MARKETDATAAPI_STATUS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_STATUS_SIZE;
}

/* Strike Price */
#define DERIBIT_MARKETDATAAPI_STRIKE_PRICE_SIZE 8

static unsigned
parse_deribit_marketdataapi_strike_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_strike_price, tvb, offset, DERIBIT_MARKETDATAAPI_STRIKE_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_STRIKE_PRICE_SIZE;
}

/* Symbol */
#define DERIBIT_MARKETDATAAPI_SYMBOL_SIZE 64

static unsigned
parse_deribit_marketdataapi_symbol(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_symbol, tvb, offset, DERIBIT_MARKETDATAAPI_SYMBOL_SIZE, ENC_ASCII);

    return offset + DERIBIT_MARKETDATAAPI_SYMBOL_SIZE;
}

/* Taker Order Id */
#define DERIBIT_MARKETDATAAPI_TAKER_ORDER_ID_SIZE 8

static unsigned
parse_deribit_marketdataapi_taker_order_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_taker_order_id, tvb, offset, DERIBIT_MARKETDATAAPI_TAKER_ORDER_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_TAKER_ORDER_ID_SIZE;
}

/* Template Id values the dispatch switches on */
#define DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_DEFINITION    10
#define DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INDEX_DEFINITION         11
#define DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INDEX_INFO               12
#define DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_INFO_14       14
#define DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_REF           15
#define DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_STATUS_UPDATE 16
#define DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BID_PUT                  20
#define DERIBIT_MARKETDATAAPI_TEMPLATE_ID_ASK_PUT                  21
#define DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BID_QTY_REDUCED          22
#define DERIBIT_MARKETDATAAPI_TEMPLATE_ID_ASK_QTY_REDUCED          23
#define DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BID_DELETE               24
#define DERIBIT_MARKETDATAAPI_TEMPLATE_ID_ASK_DELETE               25
#define DERIBIT_MARKETDATAAPI_TEMPLATE_ID_TRADE_SUMMARY            30
#define DERIBIT_MARKETDATAAPI_TEMPLATE_ID_TRADE                    31
#define DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BLOCK_TRADE              33
#define DERIBIT_MARKETDATAAPI_TEMPLATE_ID_SNAPSHOT_HEADER          100
#define DERIBIT_MARKETDATAAPI_TEMPLATE_ID_SNAPSHOT_TRAILER         101
#define DERIBIT_MARKETDATAAPI_TEMPLATE_ID_END_OF_CYCLE             119
#define DERIBIT_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REQUEST       200
#define DERIBIT_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REJECT        202
#define DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_INFO_13       13

/* Template Id */
#define DERIBIT_MARKETDATAAPI_TEMPLATE_ID_SIZE 2

static const value_string deribit_marketdataapi_template_id_vals[] = {
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_DEFINITION, "Instrument Definition Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INDEX_DEFINITION, "Index Definition Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INDEX_INFO, "Index Info Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_INFO_14, "Instrument Info Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_REF, "Instrument Ref Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_STATUS_UPDATE, "Instrument Status Update Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BID_PUT, "Bid Put Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_ASK_PUT, "Ask Put Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BID_QTY_REDUCED, "Bid Qty Reduced Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_ASK_QTY_REDUCED, "Ask Qty Reduced Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BID_DELETE, "Bid Delete Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_ASK_DELETE, "Ask Delete Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_TRADE_SUMMARY, "Trade Summary Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_TRADE, "Trade Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BLOCK_TRADE, "Block Trade Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_SNAPSHOT_HEADER, "Snapshot Header Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_SNAPSHOT_TRAILER, "Snapshot Trailer Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_END_OF_CYCLE, "End Of Cycle Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REQUEST, "Retransmit Request Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REJECT, "Retransmit Reject Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_INFO_13, "Instrument Info Message" },
    { 0, NULL }
};

static unsigned
parse_deribit_marketdataapi_template_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_template_id, tvb, offset, DERIBIT_MARKETDATAAPI_TEMPLATE_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_TEMPLATE_ID_SIZE;
}

/* Threshold Price */
#define DERIBIT_MARKETDATAAPI_THRESHOLD_PRICE_SIZE 8

static unsigned
parse_deribit_marketdataapi_threshold_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_threshold_price, tvb, offset, DERIBIT_MARKETDATAAPI_THRESHOLD_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_THRESHOLD_PRICE_SIZE;
}

/* Tick Size */
#define DERIBIT_MARKETDATAAPI_TICK_SIZE_SIZE 8

static unsigned
parse_deribit_marketdataapi_tick_size(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_tick_size, tvb, offset, DERIBIT_MARKETDATAAPI_TICK_SIZE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_TICK_SIZE_SIZE;
}

/* Timestamp */
#define DERIBIT_MARKETDATAAPI_TIMESTAMP_SIZE 8

static unsigned
parse_deribit_marketdataapi_timestamp(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_timestamp, tvb, offset, DERIBIT_MARKETDATAAPI_TIMESTAMP_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_TIMESTAMP_SIZE;
}

/* Total Filled Mantissa */
#define DERIBIT_MARKETDATAAPI_TOTAL_FILLED_MANTISSA_SIZE 8

static unsigned
parse_deribit_marketdataapi_total_filled_mantissa(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_total_filled_mantissa, tvb, offset, DERIBIT_MARKETDATAAPI_TOTAL_FILLED_MANTISSA_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_TOTAL_FILLED_MANTISSA_SIZE;
}

/* Trade Count */
#define DERIBIT_MARKETDATAAPI_TRADE_COUNT_SIZE 4

static unsigned
parse_deribit_marketdataapi_trade_count(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_trade_count, tvb, offset, DERIBIT_MARKETDATAAPI_TRADE_COUNT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_TRADE_COUNT_SIZE;
}

/* Trading Status */
#define DERIBIT_MARKETDATAAPI_TRADING_STATUS_SIZE 1

static const value_string deribit_marketdataapi_trading_status_vals[] = {
    { 0, "Open" },
    { 1, "Inactive" },
    { 2, "Settlement" },
    { 3, "Delivered" },
    { 4, "Locked" },
    { 5, "Halted" },
    { 0, NULL }
};

static unsigned
parse_deribit_marketdataapi_trading_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_trading_status, tvb, offset, DERIBIT_MARKETDATAAPI_TRADING_STATUS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_TRADING_STATUS_SIZE;
}

/* Transact Time */
#define DERIBIT_MARKETDATAAPI_TRANSACT_TIME_SIZE 8

static unsigned
parse_deribit_marketdataapi_transact_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    if (tvb_get_letoh64(tvb, offset) == 0) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_deribit_marketdataapi_transact_time, tvb, offset, DERIBIT_MARKETDATAAPI_TRANSACT_TIME_SIZE, &empty, "%s", "No Value");
    }
    else {
        proto_tree_add_item(tree, hf_deribit_marketdataapi_transact_time, tvb, offset, DERIBIT_MARKETDATAAPI_TRANSACT_TIME_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);
    }

    return offset + DERIBIT_MARKETDATAAPI_TRANSACT_TIME_SIZE;
}

/* Type */
#define DERIBIT_MARKETDATAAPI_TYPE_SIZE 1

static const value_string deribit_marketdataapi_type_vals[] = {
    { 0, "Perp Future" },
    { 1, "Option" },
    { 2, "Spot" },
    { 3, "Future Combo" },
    { 4, "Option Combo" },
    { 5, "Dated Future" },
    { 0, NULL }
};

static unsigned
parse_deribit_marketdataapi_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_type, tvb, offset, DERIBIT_MARKETDATAAPI_TYPE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_TYPE_SIZE;
}

/* Underlying */
#define DERIBIT_MARKETDATAAPI_UNDERLYING_SIZE 64

static unsigned
parse_deribit_marketdataapi_underlying(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_underlying, tvb, offset, DERIBIT_MARKETDATAAPI_UNDERLYING_SIZE, ENC_ASCII);

    return offset + DERIBIT_MARKETDATAAPI_UNDERLYING_SIZE;
}

/* Week Of Month */
#define DERIBIT_MARKETDATAAPI_WEEK_OF_MONTH_SIZE 2

static unsigned
parse_deribit_marketdataapi_week_of_month(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_week_of_month, tvb, offset, DERIBIT_MARKETDATAAPI_WEEK_OF_MONTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_WEEK_OF_MONTH_SIZE;
}

/* Year */
#define DERIBIT_MARKETDATAAPI_YEAR_SIZE 2

static unsigned
parse_deribit_marketdataapi_year(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_marketdataapi_year, tvb, offset, DERIBIT_MARKETDATAAPI_YEAR_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_YEAR_SIZE;
}

/*
 * Deribit MarketDataApi Structs
 */

/* Packet Type */
#define DERIBIT_MARKETDATAAPI_PACKET_TYPE_SIZE 2

static int * const deribit_marketdataapi_packet_type_fields[] = {
    &hf_deribit_marketdataapi_packet_reserved_bits,
    &hf_deribit_marketdataapi_retransmit,
    &hf_deribit_marketdataapi_snapshot,
    &hf_deribit_marketdataapi_incremental_update,
    NULL
};

static unsigned
parse_deribit_marketdataapi_packet_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_deribit_marketdataapi_packet_type,
        ett_deribit_marketdataapi_packet_type, deribit_marketdataapi_packet_type_fields, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_PACKET_TYPE_SIZE;
}

/* Message Flags */
#define DERIBIT_MARKETDATAAPI_MESSAGE_FLAGS_SIZE 2

static int * const deribit_marketdataapi_message_flags_fields[] = {
    &hf_deribit_marketdataapi_reserved_bits,
    &hf_deribit_marketdataapi_end_of_transaction,
    &hf_deribit_marketdataapi_start_of_transaction,
    NULL
};

static unsigned
parse_deribit_marketdataapi_message_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_deribit_marketdataapi_message_flags,
        ett_deribit_marketdataapi_message_flags, deribit_marketdataapi_message_flags_fields, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_MESSAGE_FLAGS_SIZE;
}

/* Flags */
#define DERIBIT_MARKETDATAAPI_FLAGS_SIZE 1

static int * const deribit_marketdataapi_flags_fields[] = {
    &hf_deribit_marketdataapi_reserved_4_to_8,
    &hf_deribit_marketdataapi_is_perpetual,
    &hf_deribit_marketdataapi_is_put_option,
    &hf_deribit_marketdataapi_is_reversed,
    NULL
};

static unsigned
parse_deribit_marketdataapi_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_deribit_marketdataapi_flags,
        ett_deribit_marketdataapi_flags, deribit_marketdataapi_flags_fields, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_FLAGS_SIZE;
}

/* Taker Flags */
#define DERIBIT_MARKETDATAAPI_TAKER_FLAGS_SIZE 4

static int * const deribit_marketdataapi_taker_flags_fields[] = {
    &hf_deribit_marketdataapi_reserved_4_to_32,
    &hf_deribit_marketdataapi_was_delayed,
    &hf_deribit_marketdataapi_is_liquidation,
    &hf_deribit_marketdataapi_is_sell,
    NULL
};

static unsigned
parse_deribit_marketdataapi_taker_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_deribit_marketdataapi_taker_flags,
        ett_deribit_marketdataapi_taker_flags, deribit_marketdataapi_taker_flags_fields, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_TAKER_FLAGS_SIZE;
}

/* Maker Flags */
#define DERIBIT_MARKETDATAAPI_MAKER_FLAGS_SIZE 4

static int * const deribit_marketdataapi_maker_flags_fields[] = {
    &hf_deribit_marketdataapi_reserved_4_to_32,
    &hf_deribit_marketdataapi_was_delayed,
    &hf_deribit_marketdataapi_is_liquidation,
    &hf_deribit_marketdataapi_is_sell,
    NULL
};

static unsigned
parse_deribit_marketdataapi_maker_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_deribit_marketdataapi_maker_flags,
        ett_deribit_marketdataapi_maker_flags, deribit_marketdataapi_maker_flags_fields, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_MAKER_FLAGS_SIZE;
}

/* Flags */
#define DERIBIT_MARKETDATAAPI_FLAGS_V01_SIZE 4

static int * const deribit_marketdataapi_flags_v01_fields[] = {
    &hf_deribit_marketdataapi_reserved_4_to_32,
    &hf_deribit_marketdataapi_is_perpetual,
    &hf_deribit_marketdataapi_is_put_option,
    &hf_deribit_marketdataapi_is_reversed,
    NULL
};

static unsigned
parse_deribit_marketdataapi_flags_v01(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_deribit_marketdataapi_flags_v01,
        ett_deribit_marketdataapi_flags_v01, deribit_marketdataapi_flags_v01_fields, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_FLAGS_V01_SIZE;
}

/* Taker Flags */
#define DERIBIT_MARKETDATAAPI_TAKER_FLAGS_V01_SIZE 4

static int * const deribit_marketdataapi_taker_flags_v01_fields[] = {
    &hf_deribit_marketdataapi_reserved_3_to_32,
    &hf_deribit_marketdataapi_is_liquidation,
    &hf_deribit_marketdataapi_is_sell,
    NULL
};

static unsigned
parse_deribit_marketdataapi_taker_flags_v01(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_deribit_marketdataapi_taker_flags_v01,
        ett_deribit_marketdataapi_taker_flags_v01, deribit_marketdataapi_taker_flags_v01_fields, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_TAKER_FLAGS_V01_SIZE;
}

/* Maker Flags */
#define DERIBIT_MARKETDATAAPI_MAKER_FLAGS_V01_SIZE 4

static int * const deribit_marketdataapi_maker_flags_v01_fields[] = {
    &hf_deribit_marketdataapi_reserved_3_to_32,
    &hf_deribit_marketdataapi_is_liquidation,
    &hf_deribit_marketdataapi_is_sell,
    NULL
};

static unsigned
parse_deribit_marketdataapi_maker_flags_v01(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_deribit_marketdataapi_maker_flags_v01,
        ett_deribit_marketdataapi_maker_flags_v01, deribit_marketdataapi_maker_flags_v01_fields, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_MARKETDATAAPI_MAKER_FLAGS_V01_SIZE;
}

/* Message and group dissect methods */
static unsigned dissect_deribit_marketdataapi_md_message_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_instrument_definition(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_instrument_definition_message_large_tick_sizes_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_group_size_encoding(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_instrument_definition_message_large_tick_sizes_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_deribit_marketdataapi_instrument_definition_message_legs_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_instrument_definition_message_legs_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_deribit_marketdataapi_index_definition(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_index_info(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_instrument_info(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_instrument_ref(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_instrument_status_update(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_bid_put(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_ask_put(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_bid_qty_reduced(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_ask_qty_reduced(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_bid_delete(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_ask_delete(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_trade_summary(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_trade(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_block_trade(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_snapshot_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_snapshot_trailer(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_end_of_cycle(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_retransmit_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_retransmit_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_instrument(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_logical_expiry(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_trading_status_update(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_instrument_info_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_instrument_ref_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_bid_put_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_ask_put_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_trade_summary_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_trade_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_block_trade_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_marketdataapi_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_deribit_marketdataapi_payload_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);

/* Md Message Header */
static unsigned
dissect_deribit_marketdataapi_md_message_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_marketdataapi_show_headers) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_marketdataapi_md_message_header, &item, "Md Message Header");
    }

    unsigned start = offset;

    offset = parse_deribit_marketdataapi_message_length(tvb, pinfo, group, offset);
    offset = parse_deribit_marketdataapi_template_id(tvb, pinfo, group, offset);
    offset = parse_deribit_marketdataapi_schema_version(tvb, pinfo, group, offset);
    offset = parse_deribit_marketdataapi_message_flags(tvb, pinfo, group, offset);
    offset = parse_deribit_marketdataapi_transact_time(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Instrument Definition Message */
static unsigned
dissect_deribit_marketdataapi_instrument_definition(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_name(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_index_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_underlying(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_quantity_asset(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_price_asset(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_expiry_time(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_strike_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_min_order_quantity(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_tick_size(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_quantity_exponent(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_type(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_flags(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_status(tvb, pinfo, tree, offset);
    offset = dissect_deribit_marketdataapi_instrument_definition_message_large_tick_sizes_groups(tvb, pinfo, tree, offset);
    offset = dissect_deribit_marketdataapi_instrument_definition_message_legs_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument Definition Message Large Tick Sizes Groups */
static unsigned
dissect_deribit_marketdataapi_instrument_definition_message_large_tick_sizes_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_marketdataapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_marketdataapi_instrument_definition_message_large_tick_sizes_groups, &item, "Instrument Definition Message Large Tick Sizes Groups");
    }

    unsigned start = offset;

    offset = dissect_deribit_marketdataapi_group_size_encoding(tvb, pinfo, group, offset);

    /* Instrument Definition Message Large Tick Sizes Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_letohs(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_deribit_marketdataapi_instrument_definition_message_large_tick_sizes_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Group Size Encoding */
static unsigned
dissect_deribit_marketdataapi_group_size_encoding(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_marketdataapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_marketdataapi_group_size_encoding, &item, "Group Size Encoding");
    }

    unsigned start = offset;

    offset = parse_deribit_marketdataapi_block_length(tvb, pinfo, group, offset);
    offset = parse_deribit_marketdataapi_num_in_group(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Instrument Definition Message Large Tick Sizes Group */
static unsigned
dissect_deribit_marketdataapi_instrument_definition_message_large_tick_sizes_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_marketdataapi_show_structs) {
        if (deribit_marketdataapi_pref_show_indexes) {
            group = proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_deribit_marketdataapi_instrument_definition_message_large_tick_sizes_group, &item, "Instrument Definition Message Large Tick Sizes Group %u", index);
        } else {
            group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_marketdataapi_instrument_definition_message_large_tick_sizes_group, &item, "Instrument Definition Message Large Tick Sizes Group");
        }
    }

    unsigned start = offset;

    offset = parse_deribit_marketdataapi_large_tick_size(tvb, pinfo, group, offset);
    offset = parse_deribit_marketdataapi_threshold_price(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Instrument Definition Message Legs Groups */
static unsigned
dissect_deribit_marketdataapi_instrument_definition_message_legs_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_marketdataapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_marketdataapi_instrument_definition_message_legs_groups, &item, "Instrument Definition Message Legs Groups");
    }

    unsigned start = offset;

    offset = dissect_deribit_marketdataapi_group_size_encoding(tvb, pinfo, group, offset);

    /* Instrument Definition Message Legs Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_letohs(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_deribit_marketdataapi_instrument_definition_message_legs_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Instrument Definition Message Legs Group */
static unsigned
dissect_deribit_marketdataapi_instrument_definition_message_legs_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_marketdataapi_show_structs) {
        if (deribit_marketdataapi_pref_show_indexes) {
            group = proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_deribit_marketdataapi_instrument_definition_message_legs_group, &item, "Instrument Definition Message Legs Group %u", index);
        } else {
            group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_marketdataapi_instrument_definition_message_legs_group, &item, "Instrument Definition Message Legs Group");
        }
    }

    unsigned start = offset;

    offset = parse_deribit_marketdataapi_leg_instrument_id(tvb, pinfo, group, offset);
    offset = parse_deribit_marketdataapi_ratio(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Index Definition Message */
static unsigned
dissect_deribit_marketdataapi_index_definition(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_index_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_name(tvb, pinfo, tree, offset);

    return offset;
}

/* Index Info Message */
static unsigned
dissect_deribit_marketdataapi_index_info(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_index_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_index_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument Info Message */
static unsigned
dissect_deribit_marketdataapi_instrument_info(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_min_sell_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_max_buy_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_mark_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument Ref Message */
static unsigned
dissect_deribit_marketdataapi_instrument_ref(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_current_funding(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_funding_8h(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_estimated_delivery_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_delivery_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_settlement_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_open_interest(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument Status Update Message */
static unsigned
dissect_deribit_marketdataapi_instrument_status_update(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_trading_status(tvb, pinfo, tree, offset);

    return offset;
}

/* Bid Put Message */
static unsigned
dissect_deribit_marketdataapi_bid_put(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_quantity_mantissa(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_sort_order_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Ask Put Message */
static unsigned
dissect_deribit_marketdataapi_ask_put(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_quantity_mantissa(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_sort_order_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Bid Qty Reduced Message */
static unsigned
dissect_deribit_marketdataapi_bid_qty_reduced(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_quantity_mantissa(tvb, pinfo, tree, offset);

    return offset;
}

/* Ask Qty Reduced Message */
static unsigned
dissect_deribit_marketdataapi_ask_qty_reduced(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_quantity_mantissa(tvb, pinfo, tree, offset);

    return offset;
}

/* Bid Delete Message */
static unsigned
dissect_deribit_marketdataapi_bid_delete(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_instrument_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Ask Delete Message */
static unsigned
dissect_deribit_marketdataapi_ask_delete(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_instrument_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Summary Message */
static unsigned
dissect_deribit_marketdataapi_trade_summary(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_taker_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_total_filled_mantissa(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_deepest_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_mark_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_index_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_trade_count(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_taker_flags(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Message */
static unsigned
dissect_deribit_marketdataapi_trade(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_match_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_maker_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_fill_qty_mantissa(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_fill_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_maker_flags(tvb, pinfo, tree, offset);

    return offset;
}

/* Block Trade Message */
static unsigned
dissect_deribit_marketdataapi_block_trade(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_match_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_block_trade_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_block_rfq_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_fill_qty_mantissa(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_fill_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_mark_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_index_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_implied_volatility(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_taker_flags(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_number_of_legs(tvb, pinfo, tree, offset);

    /* Padding 2: left out where the message ends before it */
    if (tvb_reported_length_remaining(tvb, offset) > 0) {
        offset = parse_deribit_marketdataapi_padding_2(tvb, pinfo, tree, offset);
    }

    /* Execution Timestamp: left out where the message ends before it */
    if (tvb_reported_length_remaining(tvb, offset) > 0) {
        offset = parse_deribit_marketdataapi_execution_timestamp(tvb, pinfo, tree, offset);
    }

    return offset;
}

/* Snapshot Header Message */
static unsigned
dissect_deribit_marketdataapi_snapshot_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_incremental_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_incremental_seq_num(tvb, pinfo, tree, offset);

    return offset;
}

/* Snapshot Trailer Message */
static unsigned
dissect_deribit_marketdataapi_snapshot_trailer(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_increment_seq_num(tvb, pinfo, tree, offset);

    return offset;
}

/* End Of Cycle Message */
static unsigned
dissect_deribit_marketdataapi_end_of_cycle(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_active_instrument_count(tvb, pinfo, tree, offset);

    return offset;
}

/* Retransmit Request Message */
static unsigned
dissect_deribit_marketdataapi_retransmit_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_begin_seq_num(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_message_count_short(tvb, pinfo, tree, offset);

    return offset;
}

/* Retransmit Reject Message */
static unsigned
dissect_deribit_marketdataapi_retransmit_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_retry_delay_nanos(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_details(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_reason(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument Message */
static unsigned
dissect_deribit_marketdataapi_instrument(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_symbol(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_name(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_base_currency(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_quote_currency(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_base_increment(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_tick_size(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_strike_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_large_tick_size_0(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_large_tick_threshold_0(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_large_tick_size_1(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_large_tick_threshold_1(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_creation_time(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_expiry_time(tvb, pinfo, tree, offset);
    offset = dissect_deribit_marketdataapi_logical_expiry(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_flags_v01(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_type(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_status(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_quantity_exponent(tvb, pinfo, tree, offset);

    return offset;
}

/* Logical Expiry */
static unsigned
dissect_deribit_marketdataapi_logical_expiry(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_marketdataapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_marketdataapi_logical_expiry, &item, "Logical Expiry");
    }

    unsigned start = offset;

    offset = parse_deribit_marketdataapi_year(tvb, pinfo, group, offset);
    offset = parse_deribit_marketdataapi_month(tvb, pinfo, group, offset);
    offset = parse_deribit_marketdataapi_week_of_month(tvb, pinfo, group, offset);
    offset = parse_deribit_marketdataapi_day_of_month(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Trading Status Update Message */
static unsigned
dissect_deribit_marketdataapi_trading_status_update(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_trading_status(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument Info Message V01 */
static unsigned
dissect_deribit_marketdataapi_instrument_info_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_min_sell_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_max_buy_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_index_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_mark_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument Ref Message V01 */
static unsigned
dissect_deribit_marketdataapi_instrument_ref_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_current_funding(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_funding_8h(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_estimated_delivery_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_delivery_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_settlement_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Bid Put Message V01 */
static unsigned
dissect_deribit_marketdataapi_bid_put_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_quantity_mantissa(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Ask Put Message V01 */
static unsigned
dissect_deribit_marketdataapi_ask_put_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_quantity_mantissa(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Summary Message V01 */
static unsigned
dissect_deribit_marketdataapi_trade_summary_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_taker_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_total_filled_mantissa(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_deepest_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_mark_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_index_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_implied_volatility(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_taker_flags_v01(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Message V01 */
static unsigned
dissect_deribit_marketdataapi_trade_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_match_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_maker_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_fill_qty_mantissa(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_fill_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_maker_flags_v01(tvb, pinfo, tree, offset);

    return offset;
}

/* Block Trade Message V01 */
static unsigned
dissect_deribit_marketdataapi_block_trade_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_marketdataapi_match_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_block_trade_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_block_rfq_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_fill_qty_mantissa(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_fill_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_mark_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_index_price(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_implied_volatility(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_taker_flags_v01(tvb, pinfo, tree, offset);
    offset = parse_deribit_marketdataapi_number_of_legs(tvb, pinfo, tree, offset);

    return offset;
}

/*
 * Deribit MarketDataApi Parse Trees, a dispatch per distinct branch definition
 */

static const value_string deribit_marketdataapi_messages[] = {
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_DEFINITION, "Instrument Definition Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INDEX_DEFINITION, "Index Definition Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INDEX_INFO, "Index Info Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_INFO_14, "Instrument Info Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_REF, "Instrument Ref Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_STATUS_UPDATE, "Instrument Status Update Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BID_PUT, "Bid Put Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_ASK_PUT, "Ask Put Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BID_QTY_REDUCED, "Bid Qty Reduced Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_ASK_QTY_REDUCED, "Ask Qty Reduced Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BID_DELETE, "Bid Delete Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_ASK_DELETE, "Ask Delete Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_TRADE_SUMMARY, "Trade Summary Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_TRADE, "Trade Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BLOCK_TRADE, "Block Trade Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_SNAPSHOT_HEADER, "Snapshot Header Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_SNAPSHOT_TRAILER, "Snapshot Trailer Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_END_OF_CYCLE, "End Of Cycle Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REQUEST, "Retransmit Request Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REJECT, "Retransmit Reject Message" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_deribit_marketdataapi_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_DEFINITION:
        return dissect_deribit_marketdataapi_instrument_definition(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INDEX_DEFINITION:
        return dissect_deribit_marketdataapi_index_definition(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INDEX_INFO:
        return dissect_deribit_marketdataapi_index_info(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_INFO_14:
        return dissect_deribit_marketdataapi_instrument_info(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_REF:
        return dissect_deribit_marketdataapi_instrument_ref(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_STATUS_UPDATE:
        return dissect_deribit_marketdataapi_instrument_status_update(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BID_PUT:
        return dissect_deribit_marketdataapi_bid_put(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_ASK_PUT:
        return dissect_deribit_marketdataapi_ask_put(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BID_QTY_REDUCED:
        return dissect_deribit_marketdataapi_bid_qty_reduced(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_ASK_QTY_REDUCED:
        return dissect_deribit_marketdataapi_ask_qty_reduced(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BID_DELETE:
        return dissect_deribit_marketdataapi_bid_delete(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_ASK_DELETE:
        return dissect_deribit_marketdataapi_ask_delete(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_TRADE_SUMMARY:
        return dissect_deribit_marketdataapi_trade_summary(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_TRADE:
        return dissect_deribit_marketdataapi_trade(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BLOCK_TRADE:
        return dissect_deribit_marketdataapi_block_trade(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_SNAPSHOT_HEADER:
        return dissect_deribit_marketdataapi_snapshot_header(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_SNAPSHOT_TRAILER:
        return dissect_deribit_marketdataapi_snapshot_trailer(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_END_OF_CYCLE:
        return dissect_deribit_marketdataapi_end_of_cycle(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REQUEST:
        return dissect_deribit_marketdataapi_retransmit_request(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REJECT:
        return dissect_deribit_marketdataapi_retransmit_reject(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string deribit_marketdataapi_messages_v01[] = {
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_DEFINITION, "Instrument Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INDEX_INFO, "Trading Status Update Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_INFO_13, "Instrument Info Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_INFO_14, "Instrument Ref Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BID_PUT, "Bid Put Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_ASK_PUT, "Ask Put Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BID_QTY_REDUCED, "Bid Qty Reduced Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_ASK_QTY_REDUCED, "Ask Qty Reduced Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BID_DELETE, "Bid Delete Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_ASK_DELETE, "Ask Delete Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_TRADE_SUMMARY, "Trade Summary Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_TRADE, "Trade Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BLOCK_TRADE, "Block Trade Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_SNAPSHOT_HEADER, "Snapshot Header Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_SNAPSHOT_TRAILER, "Snapshot Trailer Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_END_OF_CYCLE, "End Of Cycle Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REQUEST, "Retransmit Request Message" },
    { DERIBIT_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REJECT, "Retransmit Reject Message" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_deribit_marketdataapi_payload_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_DEFINITION:
        return dissect_deribit_marketdataapi_instrument(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INDEX_INFO:
        return dissect_deribit_marketdataapi_trading_status_update(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_INFO_13:
        return dissect_deribit_marketdataapi_instrument_info_v01(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_INFO_14:
        return dissect_deribit_marketdataapi_instrument_ref_v01(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BID_PUT:
        return dissect_deribit_marketdataapi_bid_put_v01(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_ASK_PUT:
        return dissect_deribit_marketdataapi_ask_put_v01(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BID_QTY_REDUCED:
        return dissect_deribit_marketdataapi_bid_qty_reduced(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_ASK_QTY_REDUCED:
        return dissect_deribit_marketdataapi_ask_qty_reduced(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BID_DELETE:
        return dissect_deribit_marketdataapi_bid_delete(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_ASK_DELETE:
        return dissect_deribit_marketdataapi_ask_delete(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_TRADE_SUMMARY:
        return dissect_deribit_marketdataapi_trade_summary_v01(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_TRADE:
        return dissect_deribit_marketdataapi_trade_v01(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BLOCK_TRADE:
        return dissect_deribit_marketdataapi_block_trade_v01(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_SNAPSHOT_HEADER:
        return dissect_deribit_marketdataapi_snapshot_header(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_SNAPSHOT_TRAILER:
        return dissect_deribit_marketdataapi_snapshot_trailer(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_END_OF_CYCLE:
        return dissect_deribit_marketdataapi_end_of_cycle(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REQUEST:
        return dissect_deribit_marketdataapi_retransmit_request(tvb, pinfo, tree, offset);
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REJECT:
        return dissect_deribit_marketdataapi_retransmit_reject(tvb, pinfo, tree, offset);
    }

    return offset;
}

/* Show preference of the dispatched message */
static bool
deribit_marketdataapi_show(uint32_t template_id)
{
    switch (template_id) {
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_DEFINITION:
        return deribit_marketdataapi_show_application_messages;
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INDEX_DEFINITION:
        return deribit_marketdataapi_show_application_messages;
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INDEX_INFO:
        return deribit_marketdataapi_show_application_messages;
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_INFO_14:
        return deribit_marketdataapi_show_application_messages;
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_REF:
        return deribit_marketdataapi_show_application_messages;
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_STATUS_UPDATE:
        return deribit_marketdataapi_show_application_messages;
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BID_PUT:
        return deribit_marketdataapi_show_application_messages;
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_ASK_PUT:
        return deribit_marketdataapi_show_application_messages;
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BID_QTY_REDUCED:
        return deribit_marketdataapi_show_application_messages;
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_ASK_QTY_REDUCED:
        return deribit_marketdataapi_show_application_messages;
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BID_DELETE:
        return deribit_marketdataapi_show_application_messages;
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_ASK_DELETE:
        return deribit_marketdataapi_show_application_messages;
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_TRADE_SUMMARY:
        return deribit_marketdataapi_show_application_messages;
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_TRADE:
        return deribit_marketdataapi_show_application_messages;
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_BLOCK_TRADE:
        return deribit_marketdataapi_show_application_messages;
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_SNAPSHOT_HEADER:
        return deribit_marketdataapi_show_application_messages;
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_SNAPSHOT_TRAILER:
        return deribit_marketdataapi_show_application_messages;
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_END_OF_CYCLE:
        return deribit_marketdataapi_show_application_messages;
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REQUEST:
        return deribit_marketdataapi_show_application_messages;
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REJECT:
        return deribit_marketdataapi_show_application_messages;
    case DERIBIT_MARKETDATAAPI_TEMPLATE_ID_INSTRUMENT_INFO_13:
        return deribit_marketdataapi_show_application_messages;
    }

    return true;
}

typedef struct deribit_marketdataapi_parse deribit_marketdataapi_parse;

struct deribit_marketdataapi_parse {
    const value_string *messages;
    unsigned (*dissect)(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
};

static const deribit_marketdataapi_parse deribit_marketdataapi_parse_v10 = { deribit_marketdataapi_messages, dissect_deribit_marketdataapi_payload };
static const deribit_marketdataapi_parse deribit_marketdataapi_parse_v01 = { deribit_marketdataapi_messages_v01, dissect_deribit_marketdataapi_payload_v01 };

/* Parse tree of the selected version */
static const deribit_marketdataapi_parse *
deribit_marketdataapi_parse_for(int version)
{
    switch (version) {
    case DERIBIT_MARKETDATAAPI_VERSION_0_1:
        return &deribit_marketdataapi_parse_v01;
    default:
        return &deribit_marketdataapi_parse_v10;
    }
}

/* Packet Header */
static unsigned
dissect_deribit_marketdataapi_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_tree *header = proto_tree_add_subtree(tree, tvb, offset, DERIBIT_MARKETDATAAPI_HEADER_SIZE,
        ett_deribit_marketdataapi_header, NULL, "Packet Header");

    offset = parse_deribit_marketdataapi_sending_time(tvb, pinfo, header, offset);
    offset = parse_deribit_marketdataapi_seq_num(tvb, pinfo, header, offset);
    offset = parse_deribit_marketdataapi_channel_id(tvb, pinfo, header, offset);
    offset = parse_deribit_marketdataapi_packet_type(tvb, pinfo, header, offset);
    offset = parse_deribit_marketdataapi_message_count(tvb, pinfo, header, offset);

    return offset;
}

/* One length prefixed message, returns the consumed size */
static unsigned
dissect_deribit_marketdataapi_message(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const deribit_marketdataapi_parse *parse)
{
    uint32_t message_length = tvb_get_letohs(tvb, offset);
    uint32_t template_id = tvb_get_letohs(tvb, offset + 2);

    const char *name = val_to_str(pinfo->pool, template_id, parse->messages, "Unknown (%u)");

    proto_tree *message = tree;

    if (deribit_marketdataapi_show(template_id)) {
        message = proto_tree_add_subtree(tree, tvb, offset, message_length, ett_deribit_marketdataapi_message, NULL, name);
    }

    unsigned position = offset;

    position = dissect_deribit_marketdataapi_md_message_header(tvb, pinfo, message, position);

    /* What reads to the end of the message needs a buffer ending there */
    tvbuff_t *bounded = tvb_new_subset_length(tvb, 0, offset + message_length);

    position = parse->dissect(bounded, pinfo, message, position, template_id);

    /* Padding: Alignment padding out to the message length */
    uint32_t padding = message_length - (uint32_t)(position - offset);

    if (padding > 0) {
        if (deribit_marketdataapi_show_padding) {
            proto_tree_add_item(message, hf_deribit_marketdataapi_padding, tvb, position, padding, ENC_NA);
        }
        position += padding;
    }

    /* The parsed fields must account for the declared length exactly */
    if (position != offset + message_length) {
        expert_add_info(pinfo, message, &ei_deribit_marketdataapi_length);
    }

    /* A message of no length would be read again from the same place: the packet ends here */
    if (message_length == 0) {
        return tvb_reported_length(tvb) - offset;
    }

    return message_length;
}

/* Counted messages, returns the position after the last message */
static unsigned
dissect_deribit_marketdataapi_messages(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t count, const deribit_marketdataapi_parse *parse)
{
    for (uint32_t index = 0; index < count; index++) {
        offset += dissect_deribit_marketdataapi_message(tvb, pinfo, tree, offset, parse);
    }

    return offset;
}

/* Packet: header then counted messages */
static int
dissect_deribit_marketdataapi(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    col_set_str(pinfo->cinfo, COL_PROTOCOL, "DERIBIT/MARKETDATAAPI");
    col_clear(pinfo->cinfo, COL_INFO);

    proto_item *item = proto_tree_add_item(tree, proto_deribit_marketdataapi, tvb, 0, -1, ENC_NA);
    proto_tree *packet = proto_item_add_subtree(item, ett_deribit_marketdataapi);

    const deribit_marketdataapi_endpoint *endpoint = deribit_marketdataapi_endpoint_of(pinfo);

    uint32_t count = tvb_get_letohs(tvb, 22);
    uint64_t seconds = tvb_get_letoh64(tvb, 0) / UINT64_C(1000000000);
    int version = deribit_marketdataapi_version(seconds);

    proto_item_append_text(item, " %s", deribit_marketdataapi_version_name(version));

    if (endpoint != NULL) {
        proto_item_append_text(item, ", %s", endpoint->name);
    }

    const deribit_marketdataapi_parse *parse = deribit_marketdataapi_parse_for(version);
    unsigned position = dissect_deribit_marketdataapi_header(tvb, pinfo, packet, 0);

    if (count == DERIBIT_MARKETDATAAPI_MESSAGE_COUNT_EMPTY_PACKET) {
        col_append_sep_str(pinfo->cinfo, COL_INFO, ", ", "Empty Packet");
        return tvb_captured_length(tvb);
    }

    col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u SBE %s", count, plurality(count, "Message", "Messages"));

    position = dissect_deribit_marketdataapi_messages(tvb, pinfo, packet, position, count, parse);

    return (int)position;
}

/* The fewest bytes any frame of the protocol holds, a header without messages */
#define DERIBIT_MARKETDATAAPI_MINIMUM_SIZE 24

/* The frame was sent to an endpoint the feed is published on, which
   tells this feed from others sharing the encoding */
static bool
deribit_marketdataapi_heur_endpoint(packet_info *pinfo)
{
    return deribit_marketdataapi_endpoint_of(pinfo) != NULL;
}

/* Does the frame pass every test of Packet? */
static bool
deribit_marketdataapi_heur_accepts(tvbuff_t *tvb _U_, packet_info *pinfo)
{
    if (!deribit_marketdataapi_heur_endpoint(pinfo)) {
        return false;
    }

    return true;
}

/* Recognize the protocol by the published endpoint it was sent to */
static bool
dissect_deribit_marketdataapi_heur(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    if (tvb_captured_length(tvb) < DERIBIT_MARKETDATAAPI_MINIMUM_SIZE) {
        return false;
    }

    if (!deribit_marketdataapi_heur_accepts(tvb, pinfo)) {
        return false;
    }

    dissect_deribit_marketdataapi(tvb, pinfo, tree, data);

    return true;
}

/*
 * Deribit MarketDataApi Registration
 */

void
proto_register_deribit_marketdataapi(void)
{
    static hf_register_info hf[] = {

        /* Fields */
        { &hf_deribit_marketdataapi_active_instrument_count,
            { "Active Instrument Count",
              "deribit.marketdataapi.activeinstrumentcount",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "activeInstrumentCount",
              HFILL } },
        { &hf_deribit_marketdataapi_base_currency,
            { "Base Currency",
              "deribit.marketdataapi.basecurrency",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "baseCurrency",
              HFILL } },
        { &hf_deribit_marketdataapi_base_increment,
            { "Base Increment",
              "deribit.marketdataapi.baseincrement",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_decimal_9_64),
              0x0,
              "baseIncrement",
              HFILL } },
        { &hf_deribit_marketdataapi_begin_seq_num,
            { "Begin Seq Num",
              "deribit.marketdataapi.beginseqnum",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "beginSeqNum",
              HFILL } },
        { &hf_deribit_marketdataapi_block_length,
            { "Block Length",
              "deribit.marketdataapi.blocklength",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "blockLength",
              HFILL } },
        { &hf_deribit_marketdataapi_block_rfq_id,
            { "Block Rfq Id",
              "deribit.marketdataapi.blockrfqid",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_nullable_int64_minus9223372036854775808),
              0x0,
              "blockRfqId",
              HFILL } },
        { &hf_deribit_marketdataapi_block_trade_id,
            { "Block Trade Id",
              "deribit.marketdataapi.blocktradeid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "blockTradeId",
              HFILL } },
        { &hf_deribit_marketdataapi_channel_id,
            { "Channel Id",
              "deribit.marketdataapi.channelid",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "Channel identifier for the product / instrument set",
              HFILL } },
        { &hf_deribit_marketdataapi_creation_time,
            { "Creation Time",
              "deribit.marketdataapi.creationtime",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "creationTime",
              HFILL } },
        { &hf_deribit_marketdataapi_current_funding,
            { "Current Funding",
              "deribit.marketdataapi.currentfunding",
              FT_DOUBLE,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_nullable_double_nan),
              0x0,
              "currentFunding",
              HFILL } },
        { &hf_deribit_marketdataapi_day_of_month,
            { "Day Of Month",
              "deribit.marketdataapi.dayofmonth",
              FT_INT16,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_nullable_int32_0),
              0x0,
              "dayOfMonth",
              HFILL } },
        { &hf_deribit_marketdataapi_deepest_price,
            { "Deepest Price",
              "deribit.marketdataapi.deepestprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_decimal_9_64),
              0x0,
              "deepestPrice",
              HFILL } },
        { &hf_deribit_marketdataapi_delivery_price,
            { "Delivery Price",
              "deribit.marketdataapi.deliveryprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "deliveryPrice",
              HFILL } },
        { &hf_deribit_marketdataapi_details,
            { "Details",
              "deribit.marketdataapi.details",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_deribit_marketdataapi_estimated_delivery_price,
            { "Estimated Delivery Price",
              "deribit.marketdataapi.estimateddeliveryprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "estimatedDeliveryPrice",
              HFILL } },
        { &hf_deribit_marketdataapi_execution_timestamp,
            { "Execution Timestamp",
              "deribit.marketdataapi.executiontimestamp",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "executionTimestamp",
              HFILL } },
        { &hf_deribit_marketdataapi_expiry_time,
            { "Expiry Time",
              "deribit.marketdataapi.expirytime",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "expiryTime",
              HFILL } },
        { &hf_deribit_marketdataapi_fill_price,
            { "Fill Price",
              "deribit.marketdataapi.fillprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_decimal_9_64),
              0x0,
              "fillPrice",
              HFILL } },
        { &hf_deribit_marketdataapi_fill_qty_mantissa,
            { "Fill Qty Mantissa",
              "deribit.marketdataapi.fillqtymantissa",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "fillQtyMantissa",
              HFILL } },
        { &hf_deribit_marketdataapi_funding_8h,
            { "Funding 8h",
              "deribit.marketdataapi.funding8h",
              FT_DOUBLE,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_nullable_double_nan),
              0x0,
              "funding8h",
              HFILL } },
        { &hf_deribit_marketdataapi_implied_volatility,
            { "Implied Volatility",
              "deribit.marketdataapi.impliedvolatility",
              FT_DOUBLE,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_nullable_double_nan),
              0x0,
              "impliedVolatility",
              HFILL } },
        { &hf_deribit_marketdataapi_increment_seq_num,
            { "Increment Seq Num",
              "deribit.marketdataapi.incrementseqnum",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "incrementSeqNum",
              HFILL } },
        { &hf_deribit_marketdataapi_incremental_seq_num,
            { "Incremental Seq Num",
              "deribit.marketdataapi.incrementalseqnum",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "incrementalSeqNum",
              HFILL } },
        { &hf_deribit_marketdataapi_incremental_timestamp,
            { "Incremental Timestamp",
              "deribit.marketdataapi.incrementaltimestamp",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "incrementalTimestamp",
              HFILL } },
        { &hf_deribit_marketdataapi_index_id,
            { "Index Id",
              "deribit.marketdataapi.indexid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "indexId",
              HFILL } },
        { &hf_deribit_marketdataapi_index_price,
            { "Index Price",
              "deribit.marketdataapi.indexprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_decimal_9_64),
              0x0,
              "indexPrice",
              HFILL } },
        { &hf_deribit_marketdataapi_instrument_id,
            { "Instrument Id",
              "deribit.marketdataapi.instrumentid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "instrumentId",
              HFILL } },
        { &hf_deribit_marketdataapi_large_tick_size,
            { "Large Tick Size",
              "deribit.marketdataapi.largeticksize",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_decimal_9_64),
              0x0,
              "largeTickSize",
              HFILL } },
        { &hf_deribit_marketdataapi_large_tick_size_0,
            { "Large Tick Size 0",
              "deribit.marketdataapi.largeticksize0",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "largeTickSize0",
              HFILL } },
        { &hf_deribit_marketdataapi_large_tick_size_1,
            { "Large Tick Size 1",
              "deribit.marketdataapi.largeticksize1",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "largeTickSize1",
              HFILL } },
        { &hf_deribit_marketdataapi_large_tick_threshold_0,
            { "Large Tick Threshold 0",
              "deribit.marketdataapi.largetickthreshold0",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "largeTickThreshold0",
              HFILL } },
        { &hf_deribit_marketdataapi_large_tick_threshold_1,
            { "Large Tick Threshold 1",
              "deribit.marketdataapi.largetickthreshold1",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "largeTickThreshold1",
              HFILL } },
        { &hf_deribit_marketdataapi_leg_instrument_id,
            { "Leg Instrument Id",
              "deribit.marketdataapi.leginstrumentid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "legInstrumentId",
              HFILL } },
        { &hf_deribit_marketdataapi_maker_order_id,
            { "Maker Order Id",
              "deribit.marketdataapi.makerorderid",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_nullable_int64_minus9223372036854775808),
              0x0,
              "makerOrderId",
              HFILL } },
        { &hf_deribit_marketdataapi_mark_price,
            { "Mark Price",
              "deribit.marketdataapi.markprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_decimal_9_64),
              0x0,
              "markPrice",
              HFILL } },
        { &hf_deribit_marketdataapi_match_id,
            { "Match Id",
              "deribit.marketdataapi.matchid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "matchId",
              HFILL } },
        { &hf_deribit_marketdataapi_max_buy_price,
            { "Max Buy Price",
              "deribit.marketdataapi.maxbuyprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_decimal_9_64),
              0x0,
              "maxBuyPrice",
              HFILL } },
        { &hf_deribit_marketdataapi_message_count,
            { "Message Count",
              "deribit.marketdataapi.messagecount",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Count of messages contained within the packet",
              HFILL } },
        { &hf_deribit_marketdataapi_message_count_short,
            { "Message Count Short",
              "deribit.marketdataapi.messagecountshort",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0x0,
              "messageCount",
              HFILL } },
        { &hf_deribit_marketdataapi_message_length,
            { "Message Length",
              "deribit.marketdataapi.messagelength",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Length of the message including this header",
              HFILL } },
        { &hf_deribit_marketdataapi_min_order_quantity,
            { "Min Order Quantity",
              "deribit.marketdataapi.minorderquantity",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "minOrderQuantity",
              HFILL } },
        { &hf_deribit_marketdataapi_min_sell_price,
            { "Min Sell Price",
              "deribit.marketdataapi.minsellprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_decimal_9_64),
              0x0,
              "minSellPrice",
              HFILL } },
        { &hf_deribit_marketdataapi_month,
            { "Month",
              "deribit.marketdataapi.month",
              FT_INT16,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_nullable_int32_0),
              0x0,
              NULL,
              HFILL } },
        { &hf_deribit_marketdataapi_name,
            { "Name",
              "deribit.marketdataapi.name",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_deribit_marketdataapi_num_in_group,
            { "Num In Group",
              "deribit.marketdataapi.numingroup",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "numInGroup",
              HFILL } },
        { &hf_deribit_marketdataapi_number_of_legs,
            { "Number Of Legs",
              "deribit.marketdataapi.numberoflegs",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "numberOfLegs",
              HFILL } },
        { &hf_deribit_marketdataapi_open_interest,
            { "Open Interest",
              "deribit.marketdataapi.openinterest",
              FT_DOUBLE,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_nullable_double_nan),
              0x0,
              "openInterest",
              HFILL } },
        { &hf_deribit_marketdataapi_order_id,
            { "Order Id",
              "deribit.marketdataapi.orderid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "orderId",
              HFILL } },
        { &hf_deribit_marketdataapi_padding,
            { "Padding",
              "deribit.marketdataapi.padding",
              FT_BYTES,
              BASE_NONE,
              NULL,
              0x0,
              "Alignment padding out to the message length",
              HFILL } },
        { &hf_deribit_marketdataapi_padding_2,
            { "Padding 2",
              "deribit.marketdataapi.padding2",
              FT_BYTES,
              BASE_NONE,
              NULL,
              0x0,
              "padding2",
              HFILL } },
        { &hf_deribit_marketdataapi_price,
            { "Price",
              "deribit.marketdataapi.price",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_decimal_9_64),
              0x0,
              NULL,
              HFILL } },
        { &hf_deribit_marketdataapi_price_asset,
            { "Price Asset",
              "deribit.marketdataapi.priceasset",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "priceAsset",
              HFILL } },
        { &hf_deribit_marketdataapi_quantity_asset,
            { "Quantity Asset",
              "deribit.marketdataapi.quantityasset",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "quantityAsset",
              HFILL } },
        { &hf_deribit_marketdataapi_quantity_exponent,
            { "Quantity Exponent",
              "deribit.marketdataapi.quantityexponent",
              FT_INT8,
              BASE_DEC,
              NULL,
              0x0,
              "quantityExponent",
              HFILL } },
        { &hf_deribit_marketdataapi_quantity_mantissa,
            { "Quantity Mantissa",
              "deribit.marketdataapi.quantitymantissa",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "quantityMantissa",
              HFILL } },
        { &hf_deribit_marketdataapi_quote_currency,
            { "Quote Currency",
              "deribit.marketdataapi.quotecurrency",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "quoteCurrency",
              HFILL } },
        { &hf_deribit_marketdataapi_ratio,
            { "Ratio",
              "deribit.marketdataapi.ratio",
              FT_INT8,
              BASE_DEC,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_deribit_marketdataapi_reason,
            { "Reason",
              "deribit.marketdataapi.reason",
              FT_INT8,
              BASE_DEC,
              VALS(deribit_marketdataapi_reason_vals),
              0x0,
              NULL,
              HFILL } },
        { &hf_deribit_marketdataapi_retry_delay_nanos,
            { "Retry Delay Nanos",
              "deribit.marketdataapi.retrydelaynanos",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "retryDelayNanos",
              HFILL } },
        { &hf_deribit_marketdataapi_schema_version,
            { "Schema Version",
              "deribit.marketdataapi.schemaversion",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_deribit_marketdataapi_sending_time,
            { "Sending Time",
              "deribit.marketdataapi.sendingtime",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "UTC timestamp of when the packet was sent, nanoseconds since Unix epoch (January 1st, 1970, 00:00:00 GMT)",
              HFILL } },
        { &hf_deribit_marketdataapi_seq_num,
            { "Seq Num",
              "deribit.marketdataapi.seqnum",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "Sequence number of the first message in the packet",
              HFILL } },
        { &hf_deribit_marketdataapi_settlement_price,
            { "Settlement Price",
              "deribit.marketdataapi.settlementprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "settlementPrice",
              HFILL } },
        { &hf_deribit_marketdataapi_sort_order_id,
            { "Sort Order Id",
              "deribit.marketdataapi.sortorderid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "sortOrderId",
              HFILL } },
        { &hf_deribit_marketdataapi_status,
            { "Status",
              "deribit.marketdataapi.status",
              FT_INT8,
              BASE_DEC,
              VALS(deribit_marketdataapi_status_vals),
              0x0,
              NULL,
              HFILL } },
        { &hf_deribit_marketdataapi_strike_price,
            { "Strike Price",
              "deribit.marketdataapi.strikeprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "strikePrice",
              HFILL } },
        { &hf_deribit_marketdataapi_symbol,
            { "Symbol",
              "deribit.marketdataapi.symbol",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_deribit_marketdataapi_taker_order_id,
            { "Taker Order Id",
              "deribit.marketdataapi.takerorderid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "takerOrderId",
              HFILL } },
        { &hf_deribit_marketdataapi_template_id,
            { "Template Id",
              "deribit.marketdataapi.templateid",
              FT_UINT16,
              BASE_DEC,
              VALS(deribit_marketdataapi_template_id_vals),
              0x0,
              "Template ID used to encode the message",
              HFILL } },
        { &hf_deribit_marketdataapi_threshold_price,
            { "Threshold Price",
              "deribit.marketdataapi.thresholdprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_decimal_9_64),
              0x0,
              "thresholdPrice",
              HFILL } },
        { &hf_deribit_marketdataapi_tick_size,
            { "Tick Size",
              "deribit.marketdataapi.ticksize",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_decimal_9_64),
              0x0,
              "tickSize",
              HFILL } },
        { &hf_deribit_marketdataapi_timestamp,
            { "Timestamp",
              "deribit.marketdataapi.timestamp",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_deribit_marketdataapi_total_filled_mantissa,
            { "Total Filled Mantissa",
              "deribit.marketdataapi.totalfilledmantissa",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "totalFilledMantissa",
              HFILL } },
        { &hf_deribit_marketdataapi_trade_count,
            { "Trade Count",
              "deribit.marketdataapi.tradecount",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "tradeCount",
              HFILL } },
        { &hf_deribit_marketdataapi_trading_status,
            { "Trading Status",
              "deribit.marketdataapi.tradingstatus",
              FT_INT8,
              BASE_DEC,
              VALS(deribit_marketdataapi_trading_status_vals),
              0x0,
              "tradingStatus",
              HFILL } },
        { &hf_deribit_marketdataapi_transact_time,
            { "Transact Time",
              "deribit.marketdataapi.transacttime",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "UTC timestamp of when the transaction occurred, nanoseconds since Unix epoch (January 1st, 1970, 00:00:00 GMT)",
              HFILL } },
        { &hf_deribit_marketdataapi_type,
            { "Type",
              "deribit.marketdataapi.type",
              FT_INT8,
              BASE_DEC,
              VALS(deribit_marketdataapi_type_vals),
              0x0,
              NULL,
              HFILL } },
        { &hf_deribit_marketdataapi_underlying,
            { "Underlying",
              "deribit.marketdataapi.underlying",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_deribit_marketdataapi_week_of_month,
            { "Week Of Month",
              "deribit.marketdataapi.weekofmonth",
              FT_INT16,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_nullable_int32_0),
              0x0,
              "weekOfMonth",
              HFILL } },
        { &hf_deribit_marketdataapi_year,
            { "Year",
              "deribit.marketdataapi.year",
              FT_INT16,
              BASE_CUSTOM,
              CF_FUNC(deribit_marketdataapi_format_nullable_int32_0),
              0x0,
              NULL,
              HFILL } },

        /* Bit Fields */
        { &hf_deribit_marketdataapi_end_of_transaction,
            { "End Of Transaction",
              "deribit.marketdataapi.endoftransaction",
              FT_BOOLEAN,
              16,
              NULL,
              0x02,
              "End of transaction indicator",
              HFILL } },
        { &hf_deribit_marketdataapi_incremental_update,
            { "Incremental Update",
              "deribit.marketdataapi.incrementalupdate",
              FT_BOOLEAN,
              16,
              NULL,
              0x01,
              "Incremental update packet indicator (Bit 0)",
              HFILL } },
        { &hf_deribit_marketdataapi_is_liquidation,
            { "Is Liquidation",
              "deribit.marketdataapi.isliquidation",
              FT_BOOLEAN,
              32,
              NULL,
              0x02,
              "isLiquidation",
              HFILL } },
        { &hf_deribit_marketdataapi_is_perpetual,
            { "Is Perpetual",
              "deribit.marketdataapi.isperpetual",
              FT_BOOLEAN,
              8,
              NULL,
              0x04,
              "isPerpetual",
              HFILL } },
        { &hf_deribit_marketdataapi_is_put_option,
            { "Is Put Option",
              "deribit.marketdataapi.isputoption",
              FT_BOOLEAN,
              8,
              NULL,
              0x02,
              "isPutOption",
              HFILL } },
        { &hf_deribit_marketdataapi_is_reversed,
            { "Is Reversed",
              "deribit.marketdataapi.isreversed",
              FT_BOOLEAN,
              8,
              NULL,
              0x01,
              "isReversed",
              HFILL } },
        { &hf_deribit_marketdataapi_is_sell,
            { "Is Sell",
              "deribit.marketdataapi.issell",
              FT_BOOLEAN,
              32,
              NULL,
              0x01,
              "isSell",
              HFILL } },
        { &hf_deribit_marketdataapi_packet_reserved_bits,
            { "Packet Reserved Bits",
              "deribit.marketdataapi.packetreservedbits",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0xFFF8,
              "Bits reserved for future use",
              HFILL } },
        { &hf_deribit_marketdataapi_reserved_3_to_32,
            { "Reserved 3 To 32",
              "deribit.marketdataapi.reserved3to32",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0xFFFFFFFC,
              "30 reserved bits",
              HFILL } },
        { &hf_deribit_marketdataapi_reserved_4_to_32,
            { "Reserved 4 To 32",
              "deribit.marketdataapi.reserved4to32",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0xFFFFFFF8,
              "29 reserved bits",
              HFILL } },
        { &hf_deribit_marketdataapi_reserved_4_to_8,
            { "Reserved 4 To 8",
              "deribit.marketdataapi.reserved4to8",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0xF8,
              "5 reserved bits",
              HFILL } },
        { &hf_deribit_marketdataapi_reserved_bits,
            { "Reserved Bits",
              "deribit.marketdataapi.reservedbits",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0xFFFC,
              "Bits reserved for future use",
              HFILL } },
        { &hf_deribit_marketdataapi_retransmit,
            { "Retransmit",
              "deribit.marketdataapi.retransmit",
              FT_BOOLEAN,
              16,
              NULL,
              0x04,
              "Retransmit packet indicator (Bit 2)",
              HFILL } },
        { &hf_deribit_marketdataapi_snapshot,
            { "Snapshot",
              "deribit.marketdataapi.snapshot",
              FT_BOOLEAN,
              16,
              NULL,
              0x02,
              "Snapshot packet indicator (Bit 1)",
              HFILL } },
        { &hf_deribit_marketdataapi_start_of_transaction,
            { "Start Of Transaction",
              "deribit.marketdataapi.startoftransaction",
              FT_BOOLEAN,
              16,
              NULL,
              0x01,
              "Start of transaction indicator",
              HFILL } },
        { &hf_deribit_marketdataapi_was_delayed,
            { "Was Delayed",
              "deribit.marketdataapi.wasdelayed",
              FT_BOOLEAN,
              32,
              NULL,
              0x04,
              "wasDelayed",
              HFILL } },

        /* Bitfields */
        { &hf_deribit_marketdataapi_packet_type,
            { "Packet Type",
              "deribit.marketdataapi.packettype",
              FT_UINT16,
              BASE_HEX,
              NULL,
              0x0,
              "Uint16 bit set carrying the packet type (INCREMENTAL_UPDATE / SNAPSHOT / RETRANSMIT)",
              HFILL } },
        { &hf_deribit_marketdataapi_message_flags,
            { "Message Flags",
              "deribit.marketdataapi.messageflags",
              FT_UINT16,
              BASE_HEX,
              NULL,
              0x0,
              "Uint16 bit set carrying transaction boundary indicators",
              HFILL } },
        { &hf_deribit_marketdataapi_flags,
            { "Flags",
              "deribit.marketdataapi.flags",
              FT_UINT8,
              BASE_HEX,
              NULL,
              0x0,
              "InstrumentFlags bit set",
              HFILL } },
        { &hf_deribit_marketdataapi_taker_flags,
            { "Taker Flags",
              "deribit.marketdataapi.takerflags",
              FT_UINT32,
              BASE_HEX,
              NULL,
              0x0,
              "TradeFlags bit set",
              HFILL } },
        { &hf_deribit_marketdataapi_maker_flags,
            { "Maker Flags",
              "deribit.marketdataapi.makerflags",
              FT_UINT32,
              BASE_HEX,
              NULL,
              0x0,
              "TradeFlags bit set",
              HFILL } },
        { &hf_deribit_marketdataapi_flags_v01,
            { "Flags",
              "deribit.marketdataapi.flags",
              FT_UINT32,
              BASE_HEX,
              NULL,
              0x0,
              "InstrumentFlags bit set",
              HFILL } },
        { &hf_deribit_marketdataapi_taker_flags_v01,
            { "Taker Flags",
              "deribit.marketdataapi.takerflags",
              FT_UINT32,
              BASE_HEX,
              NULL,
              0x0,
              "TradeFlags bit set",
              HFILL } },
        { &hf_deribit_marketdataapi_maker_flags_v01,
            { "Maker Flags",
              "deribit.marketdataapi.makerflags",
              FT_UINT32,
              BASE_HEX,
              NULL,
              0x0,
              "TradeFlags bit set",
              HFILL } },
    };

    static int *ett[] = {
        &ett_deribit_marketdataapi,
        &ett_deribit_marketdataapi_header,
        &ett_deribit_marketdataapi_message,
        &ett_deribit_marketdataapi_packet_type,
        &ett_deribit_marketdataapi_message_flags,
        &ett_deribit_marketdataapi_flags,
        &ett_deribit_marketdataapi_taker_flags,
        &ett_deribit_marketdataapi_maker_flags,
        &ett_deribit_marketdataapi_flags_v01,
        &ett_deribit_marketdataapi_taker_flags_v01,
        &ett_deribit_marketdataapi_maker_flags_v01,
        &ett_deribit_marketdataapi_md_message_header,
        &ett_deribit_marketdataapi_instrument_definition_message_large_tick_sizes_groups,
        &ett_deribit_marketdataapi_group_size_encoding,
        &ett_deribit_marketdataapi_instrument_definition_message_large_tick_sizes_group,
        &ett_deribit_marketdataapi_instrument_definition_message_legs_groups,
        &ett_deribit_marketdataapi_instrument_definition_message_legs_group,
        &ett_deribit_marketdataapi_logical_expiry,
    };

    static ei_register_info ei[] = {
        { &ei_deribit_marketdataapi_length,
            { "deribit.marketdataapi.length.invalid",
              PI_MALFORMED,
              PI_ERROR,
              "Message length does not account for the parsed fields",
              EXPFILL } },
    };

    proto_deribit_marketdataapi = proto_register_protocol("Deribit MarketDataApi", "DERIBIT/MARKETDATAAPI", "deribit.marketdataapi");

    proto_register_field_array(proto_deribit_marketdataapi, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    expert_module_t *expert_deribit_marketdataapi = expert_register_protocol(proto_deribit_marketdataapi);
    expert_register_field_array(expert_deribit_marketdataapi, ei, array_length(ei));

    module_t *preferences = prefs_register_protocol(proto_deribit_marketdataapi, NULL);

    prefs_register_enum_preference(
        preferences,
        "version",
        "Protocol version",
        "Version used when dissecting, Automatic selects by the packet send time",
        &deribit_marketdataapi_pref_version,
        deribit_marketdataapi_pref_version_vals,
        false);

    prefs_register_bool_preference(
        preferences,
        "show.headers",
        "Show Headers",
        "Show Headers in the protocol tree",
        &deribit_marketdataapi_show_headers);

    prefs_register_bool_preference(
        preferences,
        "show.applicationmessages",
        "Show Application Messages",
        "Show Application Messages in the protocol tree",
        &deribit_marketdataapi_show_application_messages);

    prefs_register_bool_preference(
        preferences,
        "show.structs",
        "Show Structs",
        "Show Structs in the protocol tree",
        &deribit_marketdataapi_show_structs);

    prefs_register_bool_preference(
        preferences,
        "show.padding",
        "Show Padding",
        "Show padding bytes in the protocol tree",
        &deribit_marketdataapi_show_padding);

    prefs_register_uint_preference(
        preferences,
        "decimal.places",
        "Decimal places",
        "Decimal places shown for scaled fields, the default is the full wire precision",
        10,
        &deribit_marketdataapi_pref_decimal_places);

    prefs_register_bool_preference(
        preferences,
        "show.indexes",
        "Show Indexes",
        "Number the entries of a repeating group in the protocol tree",
        &deribit_marketdataapi_pref_show_indexes);

    deribit_marketdataapi_handle = register_dissector("deribit.marketdataapi", dissect_deribit_marketdataapi, proto_deribit_marketdataapi);
}

void
proto_reg_handoff_deribit_marketdataapi(void)
{
    heur_dissector_add("udp", dissect_deribit_marketdataapi_heur, "Deribit MarketDataApi over UDP",
        "deribit_marketdataapi_udp", proto_deribit_marketdataapi, HEURISTIC_ENABLE);

    dissector_add_for_decode_as("udp.port", deribit_marketdataapi_handle);
}
