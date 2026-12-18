/* packet-coinbasederivatives-marketdataapi.c
 * CoinbaseDerivatives MarketDataApi Wireshark Dissector
 *
 * Protocol:
 *   Organization: Coinbase
 *   Selection: automatic by send time, or forced by preference
 *   Versions:
 *     Version  Publication
 *     1.9      Friday, September 5, 2025
 *     1.7      Thursday, April 14, 2022
 *     1.3      Monday, July 27, 2020
 *     1.2      Monday, July 27, 2020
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

void proto_register_coinbasederivatives_marketdataapi(void);
void proto_reg_handoff_coinbasederivatives_marketdataapi(void);

static dissector_handle_t coinbasederivatives_marketdataapi_handle;

static int proto_coinbasederivatives_marketdataapi;

/*
 * CoinbaseDerivatives MarketDataApi Header
 */

#define COINBASEDERIVATIVES_MARKETDATAAPI_HEADER_SIZE 24 /* Packet Header */

/*
 * CoinbaseDerivatives MarketDataApi Field Handles
 */

static int hf_coinbasederivatives_marketdataapi_active_instrument_count;
static int hf_coinbasederivatives_marketdataapi_aggressor_order_id;
static int hf_coinbasederivatives_marketdataapi_aggressor_receive_time;
static int hf_coinbasederivatives_marketdataapi_begin_seq_num;
static int hf_coinbasederivatives_marketdataapi_best_ask_implied_price;
static int hf_coinbasederivatives_marketdataapi_best_ask_implied_qty;
static int hf_coinbasederivatives_marketdataapi_best_bid_implied_price;
static int hf_coinbasederivatives_marketdataapi_best_bid_implied_qty;
static int hf_coinbasederivatives_marketdataapi_best_price;
static int hf_coinbasederivatives_marketdataapi_best_qty;
static int hf_coinbasederivatives_marketdataapi_block_length;
static int hf_coinbasederivatives_marketdataapi_buy_order_id;
static int hf_coinbasederivatives_marketdataapi_cfi_code;
static int hf_coinbasederivatives_marketdataapi_channel_id;
static int hf_coinbasederivatives_marketdataapi_close_price;
static int hf_coinbasederivatives_marketdataapi_contract_size;
static int hf_coinbasederivatives_marketdataapi_contract_size_v13;
static int hf_coinbasederivatives_marketdataapi_correlation_id;
static int hf_coinbasederivatives_marketdataapi_currency;
static int hf_coinbasederivatives_marketdataapi_day_of_month;
static int hf_coinbasederivatives_marketdataapi_day_open_price;
static int hf_coinbasederivatives_marketdataapi_deepest_price;
static int hf_coinbasederivatives_marketdataapi_definition_flags;
static int hf_coinbasederivatives_marketdataapi_definition_flags_v17;
static int hf_coinbasederivatives_marketdataapi_definition_flags_v13;
static int hf_coinbasederivatives_marketdataapi_definition_flags_v12;
static int hf_coinbasederivatives_marketdataapi_description;
static int hf_coinbasederivatives_marketdataapi_details;
static int hf_coinbasederivatives_marketdataapi_fair_value;
static int hf_coinbasederivatives_marketdataapi_fair_value_limit;
static int hf_coinbasederivatives_marketdataapi_fair_value_optional;
static int hf_coinbasederivatives_marketdataapi_final_funding_rate;
static int hf_coinbasederivatives_marketdataapi_final_funding_rate_timestamp;
static int hf_coinbasederivatives_marketdataapi_final_futures_mark_price;
static int hf_coinbasederivatives_marketdataapi_first_trading_session_date;
static int hf_coinbasederivatives_marketdataapi_flags;
static int hf_coinbasederivatives_marketdataapi_frame_length;
static int hf_coinbasederivatives_marketdataapi_funding_interval_minutes;
static int hf_coinbasederivatives_marketdataapi_funding_rate;
static int hf_coinbasederivatives_marketdataapi_funding_rate_applicable;
static int hf_coinbasederivatives_marketdataapi_futures_mark_price;
static int hf_coinbasederivatives_marketdataapi_futures_mark_price_optional;
static int hf_coinbasederivatives_marketdataapi_high_price;
static int hf_coinbasederivatives_marketdataapi_incremental_update;
static int hf_coinbasederivatives_marketdataapi_indicative_open_price;
static int hf_coinbasederivatives_marketdataapi_instr_seq_num;
static int hf_coinbasederivatives_marketdataapi_instrument_flags;
static int hf_coinbasederivatives_marketdataapi_instrument_id;
static int hf_coinbasederivatives_marketdataapi_instrument_side;
static int hf_coinbasederivatives_marketdataapi_is_announced;
static int hf_coinbasederivatives_marketdataapi_is_call;
static int hf_coinbasederivatives_marketdataapi_is_final;
static int hf_coinbasederivatives_marketdataapi_is_prior_settlement_theoretical;
static int hf_coinbasederivatives_marketdataapi_is_strike_delisted;
static int hf_coinbasederivatives_marketdataapi_large_tick;
static int hf_coinbasederivatives_marketdataapi_large_tick_threshold;
static int hf_coinbasederivatives_marketdataapi_last_instr_seq_num;
static int hf_coinbasederivatives_marketdataapi_last_trade_price;
static int hf_coinbasederivatives_marketdataapi_last_trade_qty;
static int hf_coinbasederivatives_marketdataapi_last_trade_time;
static int hf_coinbasederivatives_marketdataapi_last_trading_session_date;
static int hf_coinbasederivatives_marketdataapi_leg_1_instrument_id;
static int hf_coinbasederivatives_marketdataapi_leg_2_instrument_id;
static int hf_coinbasederivatives_marketdataapi_limit_down_price;
static int hf_coinbasederivatives_marketdataapi_limit_up_price;
static int hf_coinbasederivatives_marketdataapi_low_price;
static int hf_coinbasederivatives_marketdataapi_match_id;
static int hf_coinbasederivatives_marketdataapi_message_count;
static int hf_coinbasederivatives_marketdataapi_month;
static int hf_coinbasederivatives_marketdataapi_new_leg_1_price;
static int hf_coinbasederivatives_marketdataapi_new_leg_2_price;
static int hf_coinbasederivatives_marketdataapi_new_price;
static int hf_coinbasederivatives_marketdataapi_next_ask_implied_price;
static int hf_coinbasederivatives_marketdataapi_next_ask_implied_qty;
static int hf_coinbasederivatives_marketdataapi_next_bid_implied_price;
static int hf_coinbasederivatives_marketdataapi_next_bid_implied_qty;
static int hf_coinbasederivatives_marketdataapi_next_price;
static int hf_coinbasederivatives_marketdataapi_next_qty;
static int hf_coinbasederivatives_marketdataapi_old_contract_size;
static int hf_coinbasederivatives_marketdataapi_old_leg_1_price;
static int hf_coinbasederivatives_marketdataapi_old_leg_2_price;
static int hf_coinbasederivatives_marketdataapi_old_price;
static int hf_coinbasederivatives_marketdataapi_open_interest;
static int hf_coinbasederivatives_marketdataapi_option_expiry_type;
static int hf_coinbasederivatives_marketdataapi_order_count;
static int hf_coinbasederivatives_marketdataapi_order_id;
static int hf_coinbasederivatives_marketdataapi_packet_flags;
static int hf_coinbasederivatives_marketdataapi_padding;
static int hf_coinbasederivatives_marketdataapi_predicted_funding_rate;
static int hf_coinbasederivatives_marketdataapi_price;
static int hf_coinbasederivatives_marketdataapi_price_increment;
static int hf_coinbasederivatives_marketdataapi_prior_settlement_price;
static int hf_coinbasederivatives_marketdataapi_prior_settlement_price_v12;
static int hf_coinbasederivatives_marketdataapi_prior_settlement_price_optional;
static int hf_coinbasederivatives_marketdataapi_product_code;
static int hf_coinbasederivatives_marketdataapi_product_group;
static int hf_coinbasederivatives_marketdataapi_product_id;
static int hf_coinbasederivatives_marketdataapi_quantity;
static int hf_coinbasederivatives_marketdataapi_reason;
static int hf_coinbasederivatives_marketdataapi_reserved;
static int hf_coinbasederivatives_marketdataapi_reserved_2_to_16;
static int hf_coinbasederivatives_marketdataapi_reserved_2_to_8;
static int hf_coinbasederivatives_marketdataapi_reserved_4_to_16;
static int hf_coinbasederivatives_marketdataapi_reserved_5_to_16;
static int hf_coinbasederivatives_marketdataapi_reserved_6_to_16;
static int hf_coinbasederivatives_marketdataapi_reserved_bits;
static int hf_coinbasederivatives_marketdataapi_retransmit;
static int hf_coinbasederivatives_marketdataapi_retry_delay_nanos;
static int hf_coinbasederivatives_marketdataapi_schema_id;
static int hf_coinbasederivatives_marketdataapi_sell_order_id;
static int hf_coinbasederivatives_marketdataapi_sending_time;
static int hf_coinbasederivatives_marketdataapi_seq_num;
static int hf_coinbasederivatives_marketdataapi_settlement_price;
static int hf_coinbasederivatives_marketdataapi_small_tick;
static int hf_coinbasederivatives_marketdataapi_snapshot;
static int hf_coinbasederivatives_marketdataapi_snapshot_instrument_id;
static int hf_coinbasederivatives_marketdataapi_snapshot_seq_num;
static int hf_coinbasederivatives_marketdataapi_spot_mark_price;
static int hf_coinbasederivatives_marketdataapi_spot_mark_price_optional;
static int hf_coinbasederivatives_marketdataapi_spread_buy_convention;
static int hf_coinbasederivatives_marketdataapi_stat_type;
static int hf_coinbasederivatives_marketdataapi_strike_price;
static int hf_coinbasederivatives_marketdataapi_symbol;
static int hf_coinbasederivatives_marketdataapi_template_id;
static int hf_coinbasederivatives_marketdataapi_tick_size;
static int hf_coinbasederivatives_marketdataapi_trade_volume;
static int hf_coinbasederivatives_marketdataapi_trading_session_date;
static int hf_coinbasederivatives_marketdataapi_trading_status;
static int hf_coinbasederivatives_marketdataapi_transact_time;
static int hf_coinbasederivatives_marketdataapi_underlying_instrument_id;
static int hf_coinbasederivatives_marketdataapi_version;
static int hf_coinbasederivatives_marketdataapi_vwap_price;
static int hf_coinbasederivatives_marketdataapi_vwap_price_optional;
static int hf_coinbasederivatives_marketdataapi_week_of_month;
static int hf_coinbasederivatives_marketdataapi_year;

/*
 * CoinbaseDerivatives MarketDataApi Subtrees
 */

static int ett_coinbasederivatives_marketdataapi;
static int ett_coinbasederivatives_marketdataapi_header;
static int ett_coinbasederivatives_marketdataapi_message;
static int ett_coinbasederivatives_marketdataapi_packet_flags;
static int ett_coinbasederivatives_marketdataapi_definition_flags;
static int ett_coinbasederivatives_marketdataapi_flags;
static int ett_coinbasederivatives_marketdataapi_definition_flags_v17;
static int ett_coinbasederivatives_marketdataapi_definition_flags_v13;
static int ett_coinbasederivatives_marketdataapi_definition_flags_v12;
static int ett_coinbasederivatives_marketdataapi_message_header;
static int ett_coinbasederivatives_marketdataapi_instr_header;
static int ett_coinbasederivatives_marketdataapi_logical_expiry;

/*
 * CoinbaseDerivatives MarketDataApi Expert Information
 */

static expert_field ei_coinbasederivatives_marketdataapi_length;

/*
 * CoinbaseDerivatives MarketDataApi Preferences
 */


#define COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_AUTOMATIC 0
#define COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_9     1
#define COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_7     2
#define COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_3     3
#define COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_2     4

static const enum_val_t coinbasederivatives_marketdataapi_pref_version_vals[] = {
    { "automatic", "Automatic (by send time)", COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_AUTOMATIC },
    { "v1.9", "1.9", COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_9 },
    { "v1.7", "1.7", COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_7 },
    { "v1.3", "1.3", COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_3 },
    { "v1.2", "1.2", COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_2 },
    { NULL, NULL, 0 }
};

/* The version a frame was read with, for the protocol line */
static const char *
coinbasederivatives_marketdataapi_version_name(int version)
{
    switch (version) {
    case COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_9:
        return "1.9";
    case COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_7:
        return "1.7";
    case COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_3:
        return "1.3";
    case COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_2:
        return "1.2";
    }

    return "";
}

static int coinbasederivatives_marketdataapi_pref_version = COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_AUTOMATIC;

/* Version effective times, seconds since the unix epoch */
#define COINBASEDERIVATIVES_MARKETDATAAPI_EFFECTIVE_1_9 UINT64_C(1757030400) /* 2025-09-05 */
#define COINBASEDERIVATIVES_MARKETDATAAPI_EFFECTIVE_1_7 UINT64_C(1649894400) /* 2022-04-14 */
#define COINBASEDERIVATIVES_MARKETDATAAPI_EFFECTIVE_1_3 UINT64_C(1624838400) /* 2021-06-28 */

/* Show preferences, one per message and struct */
static bool coinbasederivatives_marketdataapi_show_headers = true;
static bool coinbasederivatives_marketdataapi_show_application_messages = true;
static bool coinbasederivatives_marketdataapi_show_structs = true;

/* Show padding preference */

static bool coinbasederivatives_marketdataapi_show_padding = false;

/* Decimal places shown, the wire precision by default */

static unsigned coinbasederivatives_marketdataapi_pref_decimal_places = 9;

/* Entries of a repeating group are numbered */

static bool coinbasederivatives_marketdataapi_pref_show_indexes = true;

/*
 * CoinbaseDerivatives MarketDataApi Methods
 */

/* Can the version have written the schema the frame declares? */
static bool
coinbasederivatives_marketdataapi_declares(int declared, int version)
{
    switch (declared) {
    case 9: return version == COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_9;
    case 7: return version == COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_7;
    case 3: return version == COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_3;
    case 2: return version == COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_2;
    default: return true;
    }
}

/* Select the protocol version, from the preference or the capture
   clock in seconds since the unix epoch, among the versions that
   can have written the schema the frame declares */
static int
coinbasederivatives_marketdataapi_version(uint64_t seconds, int declared)
{
    if (coinbasederivatives_marketdataapi_pref_version != COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_AUTOMATIC) {
        return coinbasederivatives_marketdataapi_pref_version;
    }

    if (seconds >= COINBASEDERIVATIVES_MARKETDATAAPI_EFFECTIVE_1_9 && coinbasederivatives_marketdataapi_declares(declared, COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_9)) {
        return COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_9;
    }

    if (seconds >= COINBASEDERIVATIVES_MARKETDATAAPI_EFFECTIVE_1_7 && coinbasederivatives_marketdataapi_declares(declared, COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_7)) {
        return COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_7;
    }

    if (seconds >= COINBASEDERIVATIVES_MARKETDATAAPI_EFFECTIVE_1_3 && coinbasederivatives_marketdataapi_declares(declared, COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_3)) {
        return COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_3;
    }

    if (coinbasederivatives_marketdataapi_declares(declared, COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_2)) {
        return COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_2;
    }

    if (coinbasederivatives_marketdataapi_declares(declared, COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_3)) {
        return COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_3;
    }

    if (coinbasederivatives_marketdataapi_declares(declared, COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_7)) {
        return COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_7;
    }

    return COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_9;
}

/* Round the fraction to the preferred decimal places, half away from zero */
static void
coinbasederivatives_marketdataapi_decimal_places(char *buf)
{
    char *point = strchr(buf, '.');

    if (point == NULL) {
        return;
    }

    unsigned places = coinbasederivatives_marketdataapi_pref_decimal_places;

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

/* Format an implied 8 decimal place value */
static void
coinbasederivatives_marketdataapi_format_decimal_8_32(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;
    int64_t units = value / 100000000;
    int64_t fraction = value % 100000000;

    if (fraction < 0) {
        fraction = -fraction;
    }

    if (value < 0 && units == 0) {
        snprintf(buf, ITEM_LABEL_LENGTH, "-0.%08" PRId64, fraction);
    }
    else {
        snprintf(buf, ITEM_LABEL_LENGTH, "%" PRId64 ".%08" PRId64, units, fraction);
    }

    coinbasederivatives_marketdataapi_decimal_places(buf);
}

/* Format an implied 8 decimal place value */
static void
coinbasederivatives_marketdataapi_format_decimal_8_64(char *buf, uint64_t raw)
{
    int64_t value = (int64_t)raw;
    int64_t units = value / 100000000;
    int64_t fraction = value % 100000000;

    if (fraction < 0) {
        fraction = -fraction;
    }

    if (value < 0 && units == 0) {
        snprintf(buf, ITEM_LABEL_LENGTH, "-0.%08" PRId64, fraction);
    }
    else {
        snprintf(buf, ITEM_LABEL_LENGTH, "%" PRId64 ".%08" PRId64, units, fraction);
    }

    coinbasederivatives_marketdataapi_decimal_places(buf);
}

/* Format an implied 9 decimal place value */
static void
coinbasederivatives_marketdataapi_format_decimal_9_64(char *buf, uint64_t raw)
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

    coinbasederivatives_marketdataapi_decimal_places(buf);
}

/* Format an implied 9 decimal place value */
static void
coinbasederivatives_marketdataapi_format_decimal_9_64_nullable(char *buf, uint64_t raw)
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

    coinbasederivatives_marketdataapi_decimal_places(buf);
}

/* Format a nullable integer, the label alone for the sentinel */
static void
coinbasederivatives_marketdataapi_format_nullable_int32_0(char *buf, uint32_t raw)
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
coinbasederivatives_marketdataapi_format_nullable_int32_minus2147483648(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == INT32_MIN) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%" PRId64, value);
}

/* Format a nullable integer, the label alone for the sentinel */
static void
coinbasederivatives_marketdataapi_format_nullable_int64_minus9223372036854775808(char *buf, uint64_t raw)
{
    int64_t value = (int64_t)raw;

    if (value == INT64_MIN) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%" PRId64, value);
}

/* Broadcast endpoints from the connectivity model */
typedef struct coinbasederivatives_marketdataapi_endpoint {
    uint8_t address[4];
    uint16_t port;
    const char *name;
} coinbasederivatives_marketdataapi_endpoint;

static const coinbasederivatives_marketdataapi_endpoint coinbasederivatives_marketdataapi_endpoints[] = {
    { { 233, 246, 250, 17 }, 6222, "Feed Sbe Market Data Incremental Equity Equinix CH4" },
    { { 233, 246, 250, 39 }, 6222, "Feed Sbe Market Data Incremental Equity Equinix CH4" },
    { { 233, 246, 250, 18 }, 6224, "Feed Sbe Market Data Snapshot Equity Equinix CH4" },
    { { 233, 246, 250, 40 }, 6224, "Feed Sbe Market Data Snapshot Equity Equinix CH4" },
    { { 233, 246, 250, 19 }, 6223, "Feed Sbe Market Data Incremental Non-Equity Equinix CH4" },
    { { 233, 246, 250, 41 }, 6223, "Feed Sbe Market Data Incremental Non-Equity Equinix CH4" },
    { { 233, 246, 250, 20 }, 6225, "Feed Sbe Market Data Snapshot Non-Equity Equinix CH4" },
    { { 233, 246, 250, 42 }, 6225, "Feed Sbe Market Data Snapshot Non-Equity Equinix CH4" },
    { { 233, 246, 250, 81 }, 6222, "Feed Sbe Market Data Incremental Equity Equinix NY5, Disaster Recovery" },
    { { 233, 246, 250, 103 }, 6222, "Feed Sbe Market Data Incremental Equity Equinix NY5, Disaster Recovery" },
    { { 233, 246, 250, 82 }, 6224, "Feed Sbe Market Data Snapshot Equity Equinix NY5, Disaster Recovery" },
    { { 233, 246, 250, 104 }, 6224, "Feed Sbe Market Data Snapshot Equity Equinix NY5, Disaster Recovery" },
    { { 233, 246, 250, 83 }, 6223, "Feed Sbe Market Data Incremental Non-Equity Equinix NY5, Disaster Recovery" },
    { { 233, 246, 250, 105 }, 6223, "Feed Sbe Market Data Incremental Non-Equity Equinix NY5, Disaster Recovery" },
    { { 233, 246, 250, 84 }, 6225, "Feed Sbe Market Data Snapshot Non-Equity Equinix NY5, Disaster Recovery" },
    { { 233, 246, 250, 106 }, 6225, "Feed Sbe Market Data Snapshot Non-Equity Equinix NY5, Disaster Recovery" },
    { { 233, 246, 250, 135 }, 5222, "Feed Sbe Market Data Incremental Equity Equinix NY5, Testing" },
    { { 233, 246, 250, 167 }, 5222, "Feed Sbe Market Data Incremental Equity Equinix NY5, Testing" },
    { { 233, 246, 250, 136 }, 5224, "Feed Sbe Market Data Snapshot Equity Equinix NY5, Testing" },
    { { 233, 246, 250, 168 }, 5224, "Feed Sbe Market Data Snapshot Equity Equinix NY5, Testing" },
    { { 233, 246, 250, 137 }, 5223, "Feed Sbe Market Data Incremental Non-Equity Equinix NY5, Testing" },
    { { 233, 246, 250, 169 }, 5223, "Feed Sbe Market Data Incremental Non-Equity Equinix NY5, Testing" },
    { { 233, 246, 250, 138 }, 5225, "Feed Sbe Market Data Snapshot Non-Equity Equinix NY5, Testing" },
    { { 233, 246, 250, 170 }, 5225, "Feed Sbe Market Data Snapshot Non-Equity Equinix NY5, Testing" },
};

/* The published endpoint a frame was sent to, NULL for any other destination */
static const coinbasederivatives_marketdataapi_endpoint *
coinbasederivatives_marketdataapi_endpoint_of(packet_info *pinfo)
{
    if (pinfo->net_dst.type != AT_IPv4 || pinfo->net_dst.len != 4) {
        return NULL;
    }

    for (size_t index = 0; index < array_length(coinbasederivatives_marketdataapi_endpoints); index++) {
        const coinbasederivatives_marketdataapi_endpoint *endpoint = &coinbasederivatives_marketdataapi_endpoints[index];

        if (pinfo->destport == endpoint->port && memcmp(pinfo->net_dst.data, endpoint->address, 4) == 0) {
            return endpoint;
        }
    }

    return NULL;
}

/*
 * CoinbaseDerivatives MarketDataApi Fields
 */

/* Active Instrument Count */
#define COINBASEDERIVATIVES_MARKETDATAAPI_ACTIVE_INSTRUMENT_COUNT_SIZE 4

static unsigned
parse_coinbasederivatives_marketdataapi_active_instrument_count(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_active_instrument_count, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_ACTIVE_INSTRUMENT_COUNT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_ACTIVE_INSTRUMENT_COUNT_SIZE;
}

/* Aggressor Order Id */
#define COINBASEDERIVATIVES_MARKETDATAAPI_AGGRESSOR_ORDER_ID_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_aggressor_order_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_aggressor_order_id, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_AGGRESSOR_ORDER_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_AGGRESSOR_ORDER_ID_SIZE;
}

/* Aggressor Receive Time */
#define COINBASEDERIVATIVES_MARKETDATAAPI_AGGRESSOR_RECEIVE_TIME_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_aggressor_receive_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_aggressor_receive_time, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_AGGRESSOR_RECEIVE_TIME_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_AGGRESSOR_RECEIVE_TIME_SIZE;
}

/* Begin Seq Num */
#define COINBASEDERIVATIVES_MARKETDATAAPI_BEGIN_SEQ_NUM_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_begin_seq_num(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_begin_seq_num, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_BEGIN_SEQ_NUM_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_BEGIN_SEQ_NUM_SIZE;
}

/* Best Ask Implied Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_BEST_ASK_IMPLIED_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_best_ask_implied_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_best_ask_implied_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_BEST_ASK_IMPLIED_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_BEST_ASK_IMPLIED_PRICE_SIZE;
}

/* Best Ask Implied Qty */
#define COINBASEDERIVATIVES_MARKETDATAAPI_BEST_ASK_IMPLIED_QTY_SIZE 4

static unsigned
parse_coinbasederivatives_marketdataapi_best_ask_implied_qty(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_best_ask_implied_qty, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_BEST_ASK_IMPLIED_QTY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_BEST_ASK_IMPLIED_QTY_SIZE;
}

/* Best Bid Implied Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_BEST_BID_IMPLIED_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_best_bid_implied_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_best_bid_implied_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_BEST_BID_IMPLIED_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_BEST_BID_IMPLIED_PRICE_SIZE;
}

/* Best Bid Implied Qty */
#define COINBASEDERIVATIVES_MARKETDATAAPI_BEST_BID_IMPLIED_QTY_SIZE 4

static unsigned
parse_coinbasederivatives_marketdataapi_best_bid_implied_qty(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_best_bid_implied_qty, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_BEST_BID_IMPLIED_QTY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_BEST_BID_IMPLIED_QTY_SIZE;
}

/* Best Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_BEST_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_best_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_best_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_BEST_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_BEST_PRICE_SIZE;
}

/* Best Qty */
#define COINBASEDERIVATIVES_MARKETDATAAPI_BEST_QTY_SIZE 4

static unsigned
parse_coinbasederivatives_marketdataapi_best_qty(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_best_qty, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_BEST_QTY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_BEST_QTY_SIZE;
}

/* Block Length */
#define COINBASEDERIVATIVES_MARKETDATAAPI_BLOCK_LENGTH_SIZE 2

static unsigned
parse_coinbasederivatives_marketdataapi_block_length(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_block_length, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_BLOCK_LENGTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_BLOCK_LENGTH_SIZE;
}

/* Buy Order Id */
#define COINBASEDERIVATIVES_MARKETDATAAPI_BUY_ORDER_ID_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_buy_order_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_buy_order_id, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_BUY_ORDER_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_BUY_ORDER_ID_SIZE;
}

/* Cfi Code */
#define COINBASEDERIVATIVES_MARKETDATAAPI_CFI_CODE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_cfi_code(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_cfi_code, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_CFI_CODE_SIZE, ENC_ASCII);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_CFI_CODE_SIZE;
}

/* Channel Id */
#define COINBASEDERIVATIVES_MARKETDATAAPI_CHANNEL_ID_SIZE 2

static unsigned
parse_coinbasederivatives_marketdataapi_channel_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_channel_id, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_CHANNEL_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_CHANNEL_ID_SIZE;
}

/* Close Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_CLOSE_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_close_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_close_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_CLOSE_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_CLOSE_PRICE_SIZE;
}

/* Contract Size */
#define COINBASEDERIVATIVES_MARKETDATAAPI_CONTRACT_SIZE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_contract_size(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_contract_size, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_CONTRACT_SIZE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_CONTRACT_SIZE_SIZE;
}

/* Contract Size V13 */
#define COINBASEDERIVATIVES_MARKETDATAAPI_CONTRACT_SIZE_V13_SIZE 4

static unsigned
parse_coinbasederivatives_marketdataapi_contract_size_v13(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_contract_size_v13, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_CONTRACT_SIZE_V13_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_CONTRACT_SIZE_V13_SIZE;
}

/* Correlation Id */
#define COINBASEDERIVATIVES_MARKETDATAAPI_CORRELATION_ID_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_correlation_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_correlation_id, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_CORRELATION_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_CORRELATION_ID_SIZE;
}

/* Currency */
#define COINBASEDERIVATIVES_MARKETDATAAPI_CURRENCY_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_currency(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_currency, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_CURRENCY_SIZE, ENC_ASCII);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_CURRENCY_SIZE;
}

/* Day Of Month */
#define COINBASEDERIVATIVES_MARKETDATAAPI_DAY_OF_MONTH_SIZE 2

static unsigned
parse_coinbasederivatives_marketdataapi_day_of_month(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_day_of_month, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_DAY_OF_MONTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_DAY_OF_MONTH_SIZE;
}

/* Day Open Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_DAY_OPEN_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_day_open_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_day_open_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_DAY_OPEN_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_DAY_OPEN_PRICE_SIZE;
}

/* Deepest Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_DEEPEST_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_deepest_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_deepest_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_DEEPEST_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_DEEPEST_PRICE_SIZE;
}

/* Description */
#define COINBASEDERIVATIVES_MARKETDATAAPI_DESCRIPTION_SIZE 32

static unsigned
parse_coinbasederivatives_marketdataapi_description(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_description, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_DESCRIPTION_SIZE, ENC_ASCII);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_DESCRIPTION_SIZE;
}

/* Details */
#define COINBASEDERIVATIVES_MARKETDATAAPI_DETAILS_SIZE 40

static unsigned
parse_coinbasederivatives_marketdataapi_details(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_details, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_DETAILS_SIZE, ENC_ASCII);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_DETAILS_SIZE;
}

/* Fair Value */
#define COINBASEDERIVATIVES_MARKETDATAAPI_FAIR_VALUE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_fair_value(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_fair_value, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_FAIR_VALUE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_FAIR_VALUE_SIZE;
}

/* Fair Value Limit */
#define COINBASEDERIVATIVES_MARKETDATAAPI_FAIR_VALUE_LIMIT_SIZE 4

static unsigned
parse_coinbasederivatives_marketdataapi_fair_value_limit(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_fair_value_limit, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_FAIR_VALUE_LIMIT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_FAIR_VALUE_LIMIT_SIZE;
}

/* Fair Value Optional */
#define COINBASEDERIVATIVES_MARKETDATAAPI_FAIR_VALUE_OPTIONAL_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_fair_value_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_fair_value_optional, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_FAIR_VALUE_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_FAIR_VALUE_OPTIONAL_SIZE;
}

/* Final Funding Rate */
#define COINBASEDERIVATIVES_MARKETDATAAPI_FINAL_FUNDING_RATE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_final_funding_rate(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_final_funding_rate, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_FINAL_FUNDING_RATE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_FINAL_FUNDING_RATE_SIZE;
}

/* Final Funding Rate Timestamp */
#define COINBASEDERIVATIVES_MARKETDATAAPI_FINAL_FUNDING_RATE_TIMESTAMP_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_final_funding_rate_timestamp(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    if (tvb_get_letoh64(tvb, offset) == 0x8000000000000000) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_coinbasederivatives_marketdataapi_final_funding_rate_timestamp, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_FINAL_FUNDING_RATE_TIMESTAMP_SIZE, &empty, "%s", "No Value");
    }
    else {
        proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_final_funding_rate_timestamp, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_FINAL_FUNDING_RATE_TIMESTAMP_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);
    }

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_FINAL_FUNDING_RATE_TIMESTAMP_SIZE;
}

/* Final Futures Mark Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_FINAL_FUTURES_MARK_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_final_futures_mark_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_final_futures_mark_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_FINAL_FUTURES_MARK_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_FINAL_FUTURES_MARK_PRICE_SIZE;
}

/* First Trading Session Date */
#define COINBASEDERIVATIVES_MARKETDATAAPI_FIRST_TRADING_SESSION_DATE_SIZE 2

static unsigned
parse_coinbasederivatives_marketdataapi_first_trading_session_date(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    nstime_t date = { .secs = (time_t)tvb_get_letohs(tvb, offset) * 86400, .nsecs = 0 };

    proto_tree_add_time(tree, hf_coinbasederivatives_marketdataapi_first_trading_session_date, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_FIRST_TRADING_SESSION_DATE_SIZE, &date);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_FIRST_TRADING_SESSION_DATE_SIZE;
}

/* Frame Length */
#define COINBASEDERIVATIVES_MARKETDATAAPI_FRAME_LENGTH_SIZE 2

static unsigned
parse_coinbasederivatives_marketdataapi_frame_length(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_frame_length, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_FRAME_LENGTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_FRAME_LENGTH_SIZE;
}

/* Funding Interval Minutes */
#define COINBASEDERIVATIVES_MARKETDATAAPI_FUNDING_INTERVAL_MINUTES_SIZE 4

static unsigned
parse_coinbasederivatives_marketdataapi_funding_interval_minutes(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_funding_interval_minutes, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_FUNDING_INTERVAL_MINUTES_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_FUNDING_INTERVAL_MINUTES_SIZE;
}

/* Funding Rate */
#define COINBASEDERIVATIVES_MARKETDATAAPI_FUNDING_RATE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_funding_rate(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_funding_rate, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_FUNDING_RATE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_FUNDING_RATE_SIZE;
}

/* Futures Mark Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_FUTURES_MARK_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_futures_mark_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_futures_mark_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_FUTURES_MARK_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_FUTURES_MARK_PRICE_SIZE;
}

/* Futures Mark Price Optional */
#define COINBASEDERIVATIVES_MARKETDATAAPI_FUTURES_MARK_PRICE_OPTIONAL_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_futures_mark_price_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_futures_mark_price_optional, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_FUTURES_MARK_PRICE_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_FUTURES_MARK_PRICE_OPTIONAL_SIZE;
}

/* High Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_HIGH_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_high_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_high_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_HIGH_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_HIGH_PRICE_SIZE;
}

/* Indicative Open Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_INDICATIVE_OPEN_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_indicative_open_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_indicative_open_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_INDICATIVE_OPEN_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_INDICATIVE_OPEN_PRICE_SIZE;
}

/* Instr Seq Num */
#define COINBASEDERIVATIVES_MARKETDATAAPI_INSTR_SEQ_NUM_SIZE 4

static unsigned
parse_coinbasederivatives_marketdataapi_instr_seq_num(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_instr_seq_num, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_INSTR_SEQ_NUM_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_INSTR_SEQ_NUM_SIZE;
}

/* Instrument Flags */
#define COINBASEDERIVATIVES_MARKETDATAAPI_INSTRUMENT_FLAGS_SIZE 1

static unsigned
parse_coinbasederivatives_marketdataapi_instrument_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_instrument_flags, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_INSTRUMENT_FLAGS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_INSTRUMENT_FLAGS_SIZE;
}

/* Instrument Id */
#define COINBASEDERIVATIVES_MARKETDATAAPI_INSTRUMENT_ID_SIZE 4

static unsigned
parse_coinbasederivatives_marketdataapi_instrument_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_instrument_id, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_INSTRUMENT_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_INSTRUMENT_ID_SIZE;
}

/* Instrument Side */
#define COINBASEDERIVATIVES_MARKETDATAAPI_INSTRUMENT_SIDE_SIZE 1

static const value_string coinbasederivatives_marketdataapi_instrument_side_vals[] = {
    { 1, "Buy" },
    { -1, "Sell" },
    { 0, "Opening Fill" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
coinbasederivatives_marketdataapi_format_instrument_side(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == INT8_MIN) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, coinbasederivatives_marketdataapi_instrument_side_vals, "Unknown"), value);
}

static unsigned
parse_coinbasederivatives_marketdataapi_instrument_side(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_instrument_side, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_INSTRUMENT_SIDE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_INSTRUMENT_SIDE_SIZE;
}

/* Large Tick */
#define COINBASEDERIVATIVES_MARKETDATAAPI_LARGE_TICK_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_large_tick(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_large_tick, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_LARGE_TICK_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_LARGE_TICK_SIZE;
}

/* Large Tick Threshold */
#define COINBASEDERIVATIVES_MARKETDATAAPI_LARGE_TICK_THRESHOLD_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_large_tick_threshold(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_large_tick_threshold, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_LARGE_TICK_THRESHOLD_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_LARGE_TICK_THRESHOLD_SIZE;
}

/* Last Instr Seq Num */
#define COINBASEDERIVATIVES_MARKETDATAAPI_LAST_INSTR_SEQ_NUM_SIZE 4

static unsigned
parse_coinbasederivatives_marketdataapi_last_instr_seq_num(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_last_instr_seq_num, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_LAST_INSTR_SEQ_NUM_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_LAST_INSTR_SEQ_NUM_SIZE;
}

/* Last Trade Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_LAST_TRADE_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_last_trade_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_last_trade_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_LAST_TRADE_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_LAST_TRADE_PRICE_SIZE;
}

/* Last Trade Qty */
#define COINBASEDERIVATIVES_MARKETDATAAPI_LAST_TRADE_QTY_SIZE 4

static unsigned
parse_coinbasederivatives_marketdataapi_last_trade_qty(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_last_trade_qty, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_LAST_TRADE_QTY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_LAST_TRADE_QTY_SIZE;
}

/* Last Trade Time */
#define COINBASEDERIVATIVES_MARKETDATAAPI_LAST_TRADE_TIME_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_last_trade_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    if (tvb_get_letoh64(tvb, offset) == 0x8000000000000000) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_coinbasederivatives_marketdataapi_last_trade_time, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_LAST_TRADE_TIME_SIZE, &empty, "%s", "No Value");
    }
    else {
        proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_last_trade_time, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_LAST_TRADE_TIME_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);
    }

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_LAST_TRADE_TIME_SIZE;
}

/* Last Trading Session Date */
#define COINBASEDERIVATIVES_MARKETDATAAPI_LAST_TRADING_SESSION_DATE_SIZE 2

static unsigned
parse_coinbasederivatives_marketdataapi_last_trading_session_date(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    nstime_t date = { .secs = (time_t)tvb_get_letohs(tvb, offset) * 86400, .nsecs = 0 };

    proto_tree_add_time(tree, hf_coinbasederivatives_marketdataapi_last_trading_session_date, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_LAST_TRADING_SESSION_DATE_SIZE, &date);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_LAST_TRADING_SESSION_DATE_SIZE;
}

/* Leg 1 Instrument Id */
#define COINBASEDERIVATIVES_MARKETDATAAPI_LEG_1_INSTRUMENT_ID_SIZE 4

static unsigned
parse_coinbasederivatives_marketdataapi_leg_1_instrument_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_leg_1_instrument_id, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_LEG_1_INSTRUMENT_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_LEG_1_INSTRUMENT_ID_SIZE;
}

/* Leg 2 Instrument Id */
#define COINBASEDERIVATIVES_MARKETDATAAPI_LEG_2_INSTRUMENT_ID_SIZE 4

static unsigned
parse_coinbasederivatives_marketdataapi_leg_2_instrument_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_leg_2_instrument_id, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_LEG_2_INSTRUMENT_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_LEG_2_INSTRUMENT_ID_SIZE;
}

/* Limit Down Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_LIMIT_DOWN_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_limit_down_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_limit_down_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_LIMIT_DOWN_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_LIMIT_DOWN_PRICE_SIZE;
}

/* Limit Up Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_LIMIT_UP_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_limit_up_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_limit_up_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_LIMIT_UP_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_LIMIT_UP_PRICE_SIZE;
}

/* Low Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_LOW_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_low_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_low_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_LOW_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_LOW_PRICE_SIZE;
}

/* Match Id */
#define COINBASEDERIVATIVES_MARKETDATAAPI_MATCH_ID_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_match_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_match_id, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_MATCH_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_MATCH_ID_SIZE;
}

/* Message Count */
#define COINBASEDERIVATIVES_MARKETDATAAPI_MESSAGE_COUNT_SIZE 1

static unsigned
parse_coinbasederivatives_marketdataapi_message_count(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_message_count, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_MESSAGE_COUNT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_MESSAGE_COUNT_SIZE;
}

/* Month */
#define COINBASEDERIVATIVES_MARKETDATAAPI_MONTH_SIZE 2

static unsigned
parse_coinbasederivatives_marketdataapi_month(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_month, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_MONTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_MONTH_SIZE;
}

/* New Leg 1 Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_NEW_LEG_1_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_new_leg_1_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_new_leg_1_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_NEW_LEG_1_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_NEW_LEG_1_PRICE_SIZE;
}

/* New Leg 2 Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_NEW_LEG_2_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_new_leg_2_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_new_leg_2_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_NEW_LEG_2_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_NEW_LEG_2_PRICE_SIZE;
}

/* New Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_NEW_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_new_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_new_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_NEW_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_NEW_PRICE_SIZE;
}

/* Next Ask Implied Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_NEXT_ASK_IMPLIED_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_next_ask_implied_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_next_ask_implied_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_NEXT_ASK_IMPLIED_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_NEXT_ASK_IMPLIED_PRICE_SIZE;
}

/* Next Ask Implied Qty */
#define COINBASEDERIVATIVES_MARKETDATAAPI_NEXT_ASK_IMPLIED_QTY_SIZE 4

static unsigned
parse_coinbasederivatives_marketdataapi_next_ask_implied_qty(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_next_ask_implied_qty, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_NEXT_ASK_IMPLIED_QTY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_NEXT_ASK_IMPLIED_QTY_SIZE;
}

/* Next Bid Implied Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_NEXT_BID_IMPLIED_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_next_bid_implied_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_next_bid_implied_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_NEXT_BID_IMPLIED_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_NEXT_BID_IMPLIED_PRICE_SIZE;
}

/* Next Bid Implied Qty */
#define COINBASEDERIVATIVES_MARKETDATAAPI_NEXT_BID_IMPLIED_QTY_SIZE 4

static unsigned
parse_coinbasederivatives_marketdataapi_next_bid_implied_qty(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_next_bid_implied_qty, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_NEXT_BID_IMPLIED_QTY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_NEXT_BID_IMPLIED_QTY_SIZE;
}

/* Next Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_NEXT_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_next_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_next_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_NEXT_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_NEXT_PRICE_SIZE;
}

/* Next Qty */
#define COINBASEDERIVATIVES_MARKETDATAAPI_NEXT_QTY_SIZE 4

static unsigned
parse_coinbasederivatives_marketdataapi_next_qty(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_next_qty, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_NEXT_QTY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_NEXT_QTY_SIZE;
}

/* Old Contract Size */
#define COINBASEDERIVATIVES_MARKETDATAAPI_OLD_CONTRACT_SIZE_SIZE 4

static unsigned
parse_coinbasederivatives_marketdataapi_old_contract_size(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_old_contract_size, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_OLD_CONTRACT_SIZE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_OLD_CONTRACT_SIZE_SIZE;
}

/* Old Leg 1 Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_OLD_LEG_1_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_old_leg_1_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_old_leg_1_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_OLD_LEG_1_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_OLD_LEG_1_PRICE_SIZE;
}

/* Old Leg 2 Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_OLD_LEG_2_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_old_leg_2_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_old_leg_2_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_OLD_LEG_2_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_OLD_LEG_2_PRICE_SIZE;
}

/* Old Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_OLD_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_old_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_old_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_OLD_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_OLD_PRICE_SIZE;
}

/* Open Interest */
#define COINBASEDERIVATIVES_MARKETDATAAPI_OPEN_INTEREST_SIZE 4

static unsigned
parse_coinbasederivatives_marketdataapi_open_interest(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_open_interest, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_OPEN_INTEREST_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_OPEN_INTEREST_SIZE;
}

/* Option Expiry Type */
#define COINBASEDERIVATIVES_MARKETDATAAPI_OPTION_EXPIRY_TYPE_SIZE 1

static const value_string coinbasederivatives_marketdataapi_option_expiry_type_vals[] = {
    { 0, "Weekly" },
    { 1, "Monthly" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_marketdataapi_option_expiry_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_option_expiry_type, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_OPTION_EXPIRY_TYPE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_OPTION_EXPIRY_TYPE_SIZE;
}

/* Order Count */
#define COINBASEDERIVATIVES_MARKETDATAAPI_ORDER_COUNT_SIZE 4

static unsigned
parse_coinbasederivatives_marketdataapi_order_count(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_order_count, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_ORDER_COUNT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_ORDER_COUNT_SIZE;
}

/* Order Id */
#define COINBASEDERIVATIVES_MARKETDATAAPI_ORDER_ID_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_order_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_order_id, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_ORDER_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_ORDER_ID_SIZE;
}

/* Predicted Funding Rate */
#define COINBASEDERIVATIVES_MARKETDATAAPI_PREDICTED_FUNDING_RATE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_predicted_funding_rate(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_predicted_funding_rate, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_PREDICTED_FUNDING_RATE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_PREDICTED_FUNDING_RATE_SIZE;
}

/* Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_PRICE_SIZE;
}

/* Price Increment */
#define COINBASEDERIVATIVES_MARKETDATAAPI_PRICE_INCREMENT_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_price_increment(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_price_increment, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_PRICE_INCREMENT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_PRICE_INCREMENT_SIZE;
}

/* Prior Settlement Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_PRIOR_SETTLEMENT_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_prior_settlement_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_prior_settlement_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_PRIOR_SETTLEMENT_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_PRIOR_SETTLEMENT_PRICE_SIZE;
}

/* Prior Settlement Price V12 */
#define COINBASEDERIVATIVES_MARKETDATAAPI_PRIOR_SETTLEMENT_PRICE_V12_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_prior_settlement_price_v12(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_prior_settlement_price_v12, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_PRIOR_SETTLEMENT_PRICE_V12_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_PRIOR_SETTLEMENT_PRICE_V12_SIZE;
}

/* Prior Settlement Price Optional */
#define COINBASEDERIVATIVES_MARKETDATAAPI_PRIOR_SETTLEMENT_PRICE_OPTIONAL_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_prior_settlement_price_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_prior_settlement_price_optional, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_PRIOR_SETTLEMENT_PRICE_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_PRIOR_SETTLEMENT_PRICE_OPTIONAL_SIZE;
}

/* Product Code */
#define COINBASEDERIVATIVES_MARKETDATAAPI_PRODUCT_CODE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_product_code(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_product_code, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_PRODUCT_CODE_SIZE, ENC_ASCII);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_PRODUCT_CODE_SIZE;
}

/* Product Group */
#define COINBASEDERIVATIVES_MARKETDATAAPI_PRODUCT_GROUP_SIZE 1

static const value_string coinbasederivatives_marketdataapi_product_group_vals[] = {
    { 0, "Currency" },
    { 1, "Equity" },
    { 2, "Energy" },
    { 3, "Metals" },
    { 4, "Interest Rate" },
    { 5, "Agriculture" },
    { 6, "Crypto" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_marketdataapi_product_group(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_product_group, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_PRODUCT_GROUP_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_PRODUCT_GROUP_SIZE;
}

/* Product Id */
#define COINBASEDERIVATIVES_MARKETDATAAPI_PRODUCT_ID_SIZE 4

static unsigned
parse_coinbasederivatives_marketdataapi_product_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_product_id, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_PRODUCT_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_PRODUCT_ID_SIZE;
}

/* Quantity */
#define COINBASEDERIVATIVES_MARKETDATAAPI_QUANTITY_SIZE 4

static unsigned
parse_coinbasederivatives_marketdataapi_quantity(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_quantity, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_QUANTITY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_QUANTITY_SIZE;
}

/* Reason */
#define COINBASEDERIVATIVES_MARKETDATAAPI_REASON_SIZE 1

static const value_string coinbasederivatives_marketdataapi_reason_vals[] = {
    { 1, "Seq Too Low" },
    { 2, "Seq Too High" },
    { 3, "Rate Limit Exceeded" },
    { 4, "Other Error" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_marketdataapi_reason(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_reason, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_REASON_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_REASON_SIZE;
}

/* Reserved */
#define COINBASEDERIVATIVES_MARKETDATAAPI_RESERVED_SIZE 2

static unsigned
parse_coinbasederivatives_marketdataapi_reserved(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_reserved, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_RESERVED_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_RESERVED_SIZE;
}

/* Retry Delay Nanos */
#define COINBASEDERIVATIVES_MARKETDATAAPI_RETRY_DELAY_NANOS_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_retry_delay_nanos(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_retry_delay_nanos, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_RETRY_DELAY_NANOS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_RETRY_DELAY_NANOS_SIZE;
}

/* Schema Id */
#define COINBASEDERIVATIVES_MARKETDATAAPI_SCHEMA_ID_SIZE 2

static const value_string coinbasederivatives_marketdataapi_schema_id_vals[] = {
    { 1201, "Cb Dcm Gateway Sbe Codec Marketdata" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_marketdataapi_schema_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_schema_id, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_SCHEMA_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_SCHEMA_ID_SIZE;
}

/* Sell Order Id */
#define COINBASEDERIVATIVES_MARKETDATAAPI_SELL_ORDER_ID_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_sell_order_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_sell_order_id, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_SELL_ORDER_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_SELL_ORDER_ID_SIZE;
}

/* Sending Time */
#define COINBASEDERIVATIVES_MARKETDATAAPI_SENDING_TIME_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_sending_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_sending_time, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_SENDING_TIME_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_SENDING_TIME_SIZE;
}

/* Seq Num */
#define COINBASEDERIVATIVES_MARKETDATAAPI_SEQ_NUM_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_seq_num(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_seq_num, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_SEQ_NUM_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_SEQ_NUM_SIZE;
}

/* Settlement Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_SETTLEMENT_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_settlement_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_settlement_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_SETTLEMENT_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_SETTLEMENT_PRICE_SIZE;
}

/* Small Tick */
#define COINBASEDERIVATIVES_MARKETDATAAPI_SMALL_TICK_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_small_tick(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_small_tick, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_SMALL_TICK_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_SMALL_TICK_SIZE;
}

/* Snapshot Instrument Id */
#define COINBASEDERIVATIVES_MARKETDATAAPI_SNAPSHOT_INSTRUMENT_ID_SIZE 4

static unsigned
parse_coinbasederivatives_marketdataapi_snapshot_instrument_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_snapshot_instrument_id, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_SNAPSHOT_INSTRUMENT_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_SNAPSHOT_INSTRUMENT_ID_SIZE;
}

/* Snapshot Seq Num */
#define COINBASEDERIVATIVES_MARKETDATAAPI_SNAPSHOT_SEQ_NUM_SIZE 2

static unsigned
parse_coinbasederivatives_marketdataapi_snapshot_seq_num(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_snapshot_seq_num, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_SNAPSHOT_SEQ_NUM_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_SNAPSHOT_SEQ_NUM_SIZE;
}

/* Spot Mark Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_SPOT_MARK_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_spot_mark_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_spot_mark_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_SPOT_MARK_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_SPOT_MARK_PRICE_SIZE;
}

/* Spot Mark Price Optional */
#define COINBASEDERIVATIVES_MARKETDATAAPI_SPOT_MARK_PRICE_OPTIONAL_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_spot_mark_price_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_spot_mark_price_optional, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_SPOT_MARK_PRICE_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_SPOT_MARK_PRICE_OPTIONAL_SIZE;
}

/* Spread Buy Convention */
#define COINBASEDERIVATIVES_MARKETDATAAPI_SPREAD_BUY_CONVENTION_SIZE 1

static const value_string coinbasederivatives_marketdataapi_spread_buy_convention_vals[] = {
    { 1, "Use Far Bid" },
    { -1, "Use Near Bid" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_marketdataapi_spread_buy_convention(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_spread_buy_convention, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_SPREAD_BUY_CONVENTION_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_SPREAD_BUY_CONVENTION_SIZE;
}

/* Stat Type */
#define COINBASEDERIVATIVES_MARKETDATAAPI_STAT_TYPE_SIZE 1

static const value_string coinbasederivatives_marketdataapi_stat_type_vals[] = {
    { '4', "Day Opening Price" },
    { '5', "Closing Price" },
    { '6', "Settlement Price" },
    { '7', "Trading Session High Price" },
    { '8', "Trading Session Low Price" },
    { 'F', "Reference Price" },
    { 'I', "Indicative Opening Price" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_marketdataapi_stat_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_stat_type, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_STAT_TYPE_SIZE, ENC_ASCII);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_STAT_TYPE_SIZE;
}

/* Strike Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_STRIKE_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_strike_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_strike_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_STRIKE_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_STRIKE_PRICE_SIZE;
}

/* Symbol */
#define COINBASEDERIVATIVES_MARKETDATAAPI_SYMBOL_SIZE 24

static unsigned
parse_coinbasederivatives_marketdataapi_symbol(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_symbol, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_SYMBOL_SIZE, ENC_ASCII);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_SYMBOL_SIZE;
}

/* Template Id values the dispatch switches on */
#define COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OUTRIGHT_INSTRUMENT_DEFINITION        10
#define COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_SPREAD_INSTRUMENT_DEFINITION          11
#define COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OPTION_INSTRUMENT_DEFINITION          12
#define COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADING_STATUS_UPDATE                 17
#define COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_PUT                             20
#define COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_DELETE                          21
#define COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_IMPLIED_ORDER_UPDATE                  22
#define COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_SUMMARY                         33
#define COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE                                 30
#define COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_AMEND                           31
#define COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_SPREAD_TRADE_AMEND                    34
#define COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_BUST                            32
#define COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_MARKET_STAT                           40
#define COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_SESSION_VOLUME                  41
#define COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OPEN_INTEREST                         42
#define COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_FUNDING_RATE                          43
#define COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_OUTRIGHT_INSTRUMENT_SNAPSHOT 110
#define COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_SPREAD_INSTRUMENT_SNAPSHOT   111
#define COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_OPTION_INSTRUMENT_SNAPSHOT   112
#define COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_SNAPSHOT                        120
#define COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_END_OF_SNAPSHOT                       122
#define COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_END_OF_CYCLE                          124
#define COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REQUEST                    200
#define COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REJECT                     202

/* Template Id */
#define COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_SIZE 2

static const value_string coinbasederivatives_marketdataapi_template_id_vals[] = {
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OUTRIGHT_INSTRUMENT_DEFINITION, "Outright Instrument Definition Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_SPREAD_INSTRUMENT_DEFINITION, "Spread Instrument Definition Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OPTION_INSTRUMENT_DEFINITION, "Option Instrument Definition Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADING_STATUS_UPDATE, "Trading Status Update Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_PUT, "Order Put Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_DELETE, "Order Delete Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_IMPLIED_ORDER_UPDATE, "Implied Order Update Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_SUMMARY, "Trade Summary Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE, "Trade Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_AMEND, "Trade Amend Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_SPREAD_TRADE_AMEND, "Spread Trade Amend Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_BUST, "Trade Bust Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_MARKET_STAT, "Market Stat Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_SESSION_VOLUME, "Trade Session Volume Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OPEN_INTEREST, "Open Interest Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_FUNDING_RATE, "Funding Rate Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_OUTRIGHT_INSTRUMENT_SNAPSHOT, "Start Of Outright Instrument Snapshot Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_SPREAD_INSTRUMENT_SNAPSHOT, "Start Of Spread Instrument Snapshot Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_OPTION_INSTRUMENT_SNAPSHOT, "Start Of Option Instrument Snapshot Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_SNAPSHOT, "Order Snapshot Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_END_OF_SNAPSHOT, "End Of Snapshot Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_END_OF_CYCLE, "End Of Cycle Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REQUEST, "Retransmit Request Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REJECT, "Retransmit Reject Message" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_marketdataapi_template_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_template_id, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_SIZE;
}

/* Tick Size */
#define COINBASEDERIVATIVES_MARKETDATAAPI_TICK_SIZE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_tick_size(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_tick_size, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_TICK_SIZE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_TICK_SIZE_SIZE;
}

/* Trade Volume */
#define COINBASEDERIVATIVES_MARKETDATAAPI_TRADE_VOLUME_SIZE 4

static unsigned
parse_coinbasederivatives_marketdataapi_trade_volume(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_trade_volume, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_TRADE_VOLUME_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_TRADE_VOLUME_SIZE;
}

/* Trading Session Date */
#define COINBASEDERIVATIVES_MARKETDATAAPI_TRADING_SESSION_DATE_SIZE 2

static unsigned
parse_coinbasederivatives_marketdataapi_trading_session_date(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    nstime_t date = { .secs = (time_t)tvb_get_letohs(tvb, offset) * 86400, .nsecs = 0 };

    proto_tree_add_time(tree, hf_coinbasederivatives_marketdataapi_trading_session_date, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_TRADING_SESSION_DATE_SIZE, &date);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_TRADING_SESSION_DATE_SIZE;
}

/* Trading Status */
#define COINBASEDERIVATIVES_MARKETDATAAPI_TRADING_STATUS_SIZE 1

static const value_string coinbasederivatives_marketdataapi_trading_status_vals[] = {
    { 0, "Pre Open" },
    { 1, "Open" },
    { 2, "Halt" },
    { 3, "Pause" },
    { 4, "Close" },
    { 5, "Pre Open No Cancel" },
    { 6, "Expired" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_marketdataapi_trading_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_trading_status, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_TRADING_STATUS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_TRADING_STATUS_SIZE;
}

/* Transact Time */
#define COINBASEDERIVATIVES_MARKETDATAAPI_TRANSACT_TIME_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_transact_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_transact_time, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_TRANSACT_TIME_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_TRANSACT_TIME_SIZE;
}

/* Underlying Instrument Id */
#define COINBASEDERIVATIVES_MARKETDATAAPI_UNDERLYING_INSTRUMENT_ID_SIZE 4

static unsigned
parse_coinbasederivatives_marketdataapi_underlying_instrument_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_underlying_instrument_id, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_UNDERLYING_INSTRUMENT_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_UNDERLYING_INSTRUMENT_ID_SIZE;
}

/* Version */
#define COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_SIZE 2

static unsigned
parse_coinbasederivatives_marketdataapi_version(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_version, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_SIZE;
}

/* Vwap Price */
#define COINBASEDERIVATIVES_MARKETDATAAPI_VWAP_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_vwap_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_vwap_price, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_VWAP_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_VWAP_PRICE_SIZE;
}

/* Vwap Price Optional */
#define COINBASEDERIVATIVES_MARKETDATAAPI_VWAP_PRICE_OPTIONAL_SIZE 8

static unsigned
parse_coinbasederivatives_marketdataapi_vwap_price_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_vwap_price_optional, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_VWAP_PRICE_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_VWAP_PRICE_OPTIONAL_SIZE;
}

/* Week Of Month */
#define COINBASEDERIVATIVES_MARKETDATAAPI_WEEK_OF_MONTH_SIZE 2

static unsigned
parse_coinbasederivatives_marketdataapi_week_of_month(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_week_of_month, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_WEEK_OF_MONTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_WEEK_OF_MONTH_SIZE;
}

/* Year */
#define COINBASEDERIVATIVES_MARKETDATAAPI_YEAR_SIZE 2

static unsigned
parse_coinbasederivatives_marketdataapi_year(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_marketdataapi_year, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_YEAR_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_YEAR_SIZE;
}

/*
 * CoinbaseDerivatives MarketDataApi Structs
 */

/* Packet Flags */
#define COINBASEDERIVATIVES_MARKETDATAAPI_PACKET_FLAGS_SIZE 1

static int * const coinbasederivatives_marketdataapi_packet_flags_fields[] = {
    &hf_coinbasederivatives_marketdataapi_reserved_bits,
    &hf_coinbasederivatives_marketdataapi_retransmit,
    &hf_coinbasederivatives_marketdataapi_snapshot,
    &hf_coinbasederivatives_marketdataapi_incremental_update,
    NULL
};

static unsigned
parse_coinbasederivatives_marketdataapi_packet_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_coinbasederivatives_marketdataapi_packet_flags,
        ett_coinbasederivatives_marketdataapi_packet_flags, coinbasederivatives_marketdataapi_packet_flags_fields, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_PACKET_FLAGS_SIZE;
}

/* Definition Flags */
#define COINBASEDERIVATIVES_MARKETDATAAPI_DEFINITION_FLAGS_SIZE 2

static int * const coinbasederivatives_marketdataapi_definition_flags_fields[] = {
    &hf_coinbasederivatives_marketdataapi_reserved_6_to_16,
    &hf_coinbasederivatives_marketdataapi_funding_rate_applicable,
    &hf_coinbasederivatives_marketdataapi_is_strike_delisted,
    &hf_coinbasederivatives_marketdataapi_is_call,
    &hf_coinbasederivatives_marketdataapi_is_announced,
    &hf_coinbasederivatives_marketdataapi_is_prior_settlement_theoretical,
    NULL
};

static unsigned
parse_coinbasederivatives_marketdataapi_definition_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_coinbasederivatives_marketdataapi_definition_flags,
        ett_coinbasederivatives_marketdataapi_definition_flags, coinbasederivatives_marketdataapi_definition_flags_fields, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_DEFINITION_FLAGS_SIZE;
}

/* Flags */
#define COINBASEDERIVATIVES_MARKETDATAAPI_FLAGS_SIZE 1

static int * const coinbasederivatives_marketdataapi_flags_fields[] = {
    &hf_coinbasederivatives_marketdataapi_reserved_2_to_8,
    &hf_coinbasederivatives_marketdataapi_is_final,
    NULL
};

static unsigned
parse_coinbasederivatives_marketdataapi_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_coinbasederivatives_marketdataapi_flags,
        ett_coinbasederivatives_marketdataapi_flags, coinbasederivatives_marketdataapi_flags_fields, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_FLAGS_SIZE;
}

/* Definition Flags */
#define COINBASEDERIVATIVES_MARKETDATAAPI_DEFINITION_FLAGS_V17_SIZE 2

static int * const coinbasederivatives_marketdataapi_definition_flags_v17_fields[] = {
    &hf_coinbasederivatives_marketdataapi_reserved_5_to_16,
    &hf_coinbasederivatives_marketdataapi_is_strike_delisted,
    &hf_coinbasederivatives_marketdataapi_is_call,
    &hf_coinbasederivatives_marketdataapi_is_announced,
    &hf_coinbasederivatives_marketdataapi_is_prior_settlement_theoretical,
    NULL
};

static unsigned
parse_coinbasederivatives_marketdataapi_definition_flags_v17(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_coinbasederivatives_marketdataapi_definition_flags_v17,
        ett_coinbasederivatives_marketdataapi_definition_flags_v17, coinbasederivatives_marketdataapi_definition_flags_v17_fields, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_DEFINITION_FLAGS_V17_SIZE;
}

/* Definition Flags */
#define COINBASEDERIVATIVES_MARKETDATAAPI_DEFINITION_FLAGS_V13_SIZE 2

static int * const coinbasederivatives_marketdataapi_definition_flags_v13_fields[] = {
    &hf_coinbasederivatives_marketdataapi_reserved_4_to_16,
    &hf_coinbasederivatives_marketdataapi_is_call,
    &hf_coinbasederivatives_marketdataapi_is_announced,
    &hf_coinbasederivatives_marketdataapi_is_prior_settlement_theoretical,
    NULL
};

static unsigned
parse_coinbasederivatives_marketdataapi_definition_flags_v13(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_coinbasederivatives_marketdataapi_definition_flags_v13,
        ett_coinbasederivatives_marketdataapi_definition_flags_v13, coinbasederivatives_marketdataapi_definition_flags_v13_fields, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_DEFINITION_FLAGS_V13_SIZE;
}

/* Definition Flags */
#define COINBASEDERIVATIVES_MARKETDATAAPI_DEFINITION_FLAGS_V12_SIZE 2

static int * const coinbasederivatives_marketdataapi_definition_flags_v12_fields[] = {
    &hf_coinbasederivatives_marketdataapi_reserved_2_to_16,
    &hf_coinbasederivatives_marketdataapi_is_prior_settlement_theoretical,
    NULL
};

static unsigned
parse_coinbasederivatives_marketdataapi_definition_flags_v12(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_coinbasederivatives_marketdataapi_definition_flags_v12,
        ett_coinbasederivatives_marketdataapi_definition_flags_v12, coinbasederivatives_marketdataapi_definition_flags_v12_fields, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_MARKETDATAAPI_DEFINITION_FLAGS_V12_SIZE;
}

/* Message and group dissect methods */
static unsigned dissect_coinbasederivatives_marketdataapi_message_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_outright_instrument_definition(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_instr_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_logical_expiry(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_spread_instrument_definition(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_option_instrument_definition(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_trading_status_update(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_order_put(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_order_delete(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_implied_order_update(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_trade_summary(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_trade(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_trade_amend(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_spread_trade_amend(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_trade_bust(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_market_stat(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_trade_session_volume(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_open_interest(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_funding_rate(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_start_of_outright_instrument_snapshot(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_start_of_spread_instrument_snapshot(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_start_of_option_instrument_snapshot(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_order_snapshot(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_end_of_snapshot(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_end_of_cycle(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_retransmit_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_retransmit_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_outright_instrument_definition_v17(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_spread_instrument_definition_v17(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_option_instrument_definition_v17(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_start_of_outright_instrument_snapshot_v17(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_start_of_option_instrument_snapshot_v17(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_end_of_snapshot_v17(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_outright_instrument_definition_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_spread_instrument_definition_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_option_instrument_definition_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_start_of_outright_instrument_snapshot_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_start_of_spread_instrument_snapshot_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_start_of_option_instrument_snapshot_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_end_of_snapshot_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_outright_instrument_definition_v12(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_spread_instrument_definition_v12(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_start_of_outright_instrument_snapshot_v12(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_start_of_spread_instrument_snapshot_v12(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_end_of_snapshot_v12(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_marketdataapi_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_coinbasederivatives_marketdataapi_payload_v17(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_coinbasederivatives_marketdataapi_payload_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_coinbasederivatives_marketdataapi_payload_v12(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);

/* Message Header */
static unsigned
dissect_coinbasederivatives_marketdataapi_message_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (coinbasederivatives_marketdataapi_show_headers) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_coinbasederivatives_marketdataapi_message_header, &item, "Message Header");
    }

    unsigned start = offset;

    offset = parse_coinbasederivatives_marketdataapi_frame_length(tvb, pinfo, group, offset);
    offset = parse_coinbasederivatives_marketdataapi_block_length(tvb, pinfo, group, offset);
    offset = parse_coinbasederivatives_marketdataapi_template_id(tvb, pinfo, group, offset);
    offset = parse_coinbasederivatives_marketdataapi_schema_id(tvb, pinfo, group, offset);
    offset = parse_coinbasederivatives_marketdataapi_version(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Outright Instrument Definition Message */
static unsigned
dissect_coinbasederivatives_marketdataapi_outright_instrument_definition(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_coinbasederivatives_marketdataapi_instr_header(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_symbol(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_description(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_tick_size(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_currency(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_first_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_old_contract_size(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_prior_settlement_price_optional(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_settlement_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_limit_down_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_limit_up_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_group(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_status(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_definition_flags(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_contract_size(tvb, pinfo, tree, offset);
    offset = dissect_coinbasederivatives_marketdataapi_logical_expiry(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_funding_interval_minutes(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_fair_value_limit(tvb, pinfo, tree, offset);

    return offset;
}

/* Instr Header */
static unsigned
dissect_coinbasederivatives_marketdataapi_instr_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (coinbasederivatives_marketdataapi_show_headers) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_coinbasederivatives_marketdataapi_instr_header, &item, "Instr Header");
    }

    unsigned start = offset;

    offset = parse_coinbasederivatives_marketdataapi_instrument_flags(tvb, pinfo, group, offset);
    offset = parse_coinbasederivatives_marketdataapi_instrument_side(tvb, pinfo, group, offset);
    offset = parse_coinbasederivatives_marketdataapi_instrument_id(tvb, pinfo, group, offset);
    offset = parse_coinbasederivatives_marketdataapi_instr_seq_num(tvb, pinfo, group, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_session_date(tvb, pinfo, group, offset);
    offset = parse_coinbasederivatives_marketdataapi_reserved(tvb, pinfo, group, offset);
    offset = parse_coinbasederivatives_marketdataapi_transact_time(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Logical Expiry */
static unsigned
dissect_coinbasederivatives_marketdataapi_logical_expiry(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (coinbasederivatives_marketdataapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_coinbasederivatives_marketdataapi_logical_expiry, &item, "Logical Expiry");
    }

    unsigned start = offset;

    offset = parse_coinbasederivatives_marketdataapi_year(tvb, pinfo, group, offset);
    offset = parse_coinbasederivatives_marketdataapi_month(tvb, pinfo, group, offset);
    offset = parse_coinbasederivatives_marketdataapi_week_of_month(tvb, pinfo, group, offset);
    offset = parse_coinbasederivatives_marketdataapi_day_of_month(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Spread Instrument Definition Message */
static unsigned
dissect_coinbasederivatives_marketdataapi_spread_instrument_definition(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_coinbasederivatives_marketdataapi_instr_header(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_symbol(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_description(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_tick_size(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_currency(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_first_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_old_contract_size(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_prior_settlement_price_optional(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_settlement_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_limit_down_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_limit_up_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_group(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_status(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_leg_1_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_leg_2_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_spread_buy_convention(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_definition_flags(tvb, pinfo, tree, offset);
    offset = dissect_coinbasederivatives_marketdataapi_logical_expiry(tvb, pinfo, tree, offset);

    return offset;
}

/* Option Instrument Definition Message */
static unsigned
dissect_coinbasederivatives_marketdataapi_option_instrument_definition(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_coinbasederivatives_marketdataapi_instr_header(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_symbol(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_description(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_small_tick(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_large_tick(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_large_tick_threshold(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_strike_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_first_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_prior_settlement_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_settlement_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_underlying_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_group(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_status(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_definition_flags(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_option_expiry_type(tvb, pinfo, tree, offset);
    offset = dissect_coinbasederivatives_marketdataapi_logical_expiry(tvb, pinfo, tree, offset);

    return offset;
}

/* Trading Status Update Message */
static unsigned
dissect_coinbasederivatives_marketdataapi_trading_status_update(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_coinbasederivatives_marketdataapi_instr_header(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_limit_down_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_limit_up_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_status(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Put Message */
static unsigned
dissect_coinbasederivatives_marketdataapi_order_put(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_coinbasederivatives_marketdataapi_instr_header(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_quantity(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Delete Message */
static unsigned
dissect_coinbasederivatives_marketdataapi_order_delete(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_coinbasederivatives_marketdataapi_instr_header(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_order_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Implied Order Update Message */
static unsigned
dissect_coinbasederivatives_marketdataapi_implied_order_update(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_coinbasederivatives_marketdataapi_instr_header(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_best_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_next_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_best_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_next_qty(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Summary Message */
static unsigned
dissect_coinbasederivatives_marketdataapi_trade_summary(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_coinbasederivatives_marketdataapi_instr_header(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_aggressor_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_aggressor_receive_time(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_vwap_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_deepest_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_quantity(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Message */
static unsigned
dissect_coinbasederivatives_marketdataapi_trade(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_coinbasederivatives_marketdataapi_instr_header(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_match_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_buy_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_sell_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_quantity(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Amend Message */
static unsigned
dissect_coinbasederivatives_marketdataapi_trade_amend(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_coinbasederivatives_marketdataapi_instr_header(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_match_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_buy_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_sell_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_old_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_new_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Spread Trade Amend Message */
static unsigned
dissect_coinbasederivatives_marketdataapi_spread_trade_amend(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_coinbasederivatives_marketdataapi_instr_header(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_match_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_buy_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_sell_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_old_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_new_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_old_leg_1_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_new_leg_1_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_old_leg_2_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_new_leg_2_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Bust Message */
static unsigned
dissect_coinbasederivatives_marketdataapi_trade_bust(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_coinbasederivatives_marketdataapi_instr_header(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_match_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_buy_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_sell_order_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Market Stat Message */
static unsigned
dissect_coinbasederivatives_marketdataapi_market_stat(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_coinbasederivatives_marketdataapi_instr_header(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_stat_type(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Session Volume Message */
static unsigned
dissect_coinbasederivatives_marketdataapi_trade_session_volume(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_coinbasederivatives_marketdataapi_instr_header(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_vwap_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trade_volume(tvb, pinfo, tree, offset);

    return offset;
}

/* Open Interest Message */
static unsigned
dissect_coinbasederivatives_marketdataapi_open_interest(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_coinbasederivatives_marketdataapi_instr_header(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_quantity(tvb, pinfo, tree, offset);

    return offset;
}

/* Funding Rate Message */
static unsigned
dissect_coinbasederivatives_marketdataapi_funding_rate(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_coinbasederivatives_marketdataapi_instr_header(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_funding_rate(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_futures_mark_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_spot_mark_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_fair_value(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_final_funding_rate_timestamp(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_flags(tvb, pinfo, tree, offset);

    return offset;
}

/* Start Of Outright Instrument Snapshot Message */
static unsigned
dissect_coinbasederivatives_marketdataapi_start_of_outright_instrument_snapshot(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_marketdataapi_snapshot_seq_num(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_instr_seq_num(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_symbol(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_description(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_tick_size(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_currency(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_old_contract_size(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_order_count(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_first_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_group(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_status(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_contract_size(tvb, pinfo, tree, offset);
    offset = dissect_coinbasederivatives_marketdataapi_logical_expiry(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_funding_interval_minutes(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_fair_value_limit(tvb, pinfo, tree, offset);

    return offset;
}

/* Start Of Spread Instrument Snapshot Message */
static unsigned
dissect_coinbasederivatives_marketdataapi_start_of_spread_instrument_snapshot(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_marketdataapi_snapshot_seq_num(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_instr_seq_num(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_symbol(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_description(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_tick_size(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_currency(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_old_contract_size(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_order_count(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_first_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_group(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_status(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_leg_1_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_leg_2_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_spread_buy_convention(tvb, pinfo, tree, offset);
    offset = dissect_coinbasederivatives_marketdataapi_logical_expiry(tvb, pinfo, tree, offset);

    return offset;
}

/* Start Of Option Instrument Snapshot Message */
static unsigned
dissect_coinbasederivatives_marketdataapi_start_of_option_instrument_snapshot(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_marketdataapi_snapshot_seq_num(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_instr_seq_num(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_symbol(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_description(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_small_tick(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_large_tick(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_large_tick_threshold(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_strike_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_underlying_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_order_count(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_first_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_group(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_status(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_definition_flags(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_option_expiry_type(tvb, pinfo, tree, offset);
    offset = dissect_coinbasederivatives_marketdataapi_logical_expiry(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Snapshot Message */
static unsigned
dissect_coinbasederivatives_marketdataapi_order_snapshot(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_marketdataapi_snapshot_seq_num(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_quantity(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_transact_time(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_price(tvb, pinfo, tree, offset);

    return offset;
}

/* End Of Snapshot Message */
static unsigned
dissect_coinbasederivatives_marketdataapi_end_of_snapshot(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_marketdataapi_snapshot_seq_num(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trade_volume(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_indicative_open_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_day_open_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_close_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_low_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_high_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_vwap_price_optional(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_settlement_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trade_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trade_time(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_best_bid_implied_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_best_ask_implied_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_next_bid_implied_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_next_ask_implied_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_limit_down_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_limit_up_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trade_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_open_interest(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_best_bid_implied_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_best_ask_implied_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_next_bid_implied_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_next_ask_implied_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_prior_settlement_price_optional(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_definition_flags(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_final_funding_rate(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_final_futures_mark_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_final_funding_rate_timestamp(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_futures_mark_price_optional(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_predicted_funding_rate(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_spot_mark_price_optional(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_fair_value_optional(tvb, pinfo, tree, offset);

    return offset;
}

/* End Of Cycle Message */
static unsigned
dissect_coinbasederivatives_marketdataapi_end_of_cycle(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_marketdataapi_active_instrument_count(tvb, pinfo, tree, offset);

    return offset;
}

/* Retransmit Request Message */
static unsigned
dissect_coinbasederivatives_marketdataapi_retransmit_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_marketdataapi_begin_seq_num(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_message_count(tvb, pinfo, tree, offset);

    return offset;
}

/* Retransmit Reject Message */
static unsigned
dissect_coinbasederivatives_marketdataapi_retransmit_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_marketdataapi_retry_delay_nanos(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_details(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_reason(tvb, pinfo, tree, offset);

    return offset;
}

/* Outright Instrument Definition Message V17 */
static unsigned
dissect_coinbasederivatives_marketdataapi_outright_instrument_definition_v17(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_coinbasederivatives_marketdataapi_instr_header(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_symbol(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_description(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_tick_size(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_currency(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_first_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_old_contract_size(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_prior_settlement_price_optional(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_settlement_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_limit_down_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_limit_up_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_group(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_status(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_definition_flags_v17(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_contract_size(tvb, pinfo, tree, offset);
    offset = dissect_coinbasederivatives_marketdataapi_logical_expiry(tvb, pinfo, tree, offset);

    return offset;
}

/* Spread Instrument Definition Message V17 */
static unsigned
dissect_coinbasederivatives_marketdataapi_spread_instrument_definition_v17(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_coinbasederivatives_marketdataapi_instr_header(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_symbol(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_description(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_tick_size(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_currency(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_first_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_old_contract_size(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_prior_settlement_price_optional(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_settlement_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_limit_down_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_limit_up_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_group(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_status(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_leg_1_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_leg_2_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_spread_buy_convention(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_definition_flags_v17(tvb, pinfo, tree, offset);
    offset = dissect_coinbasederivatives_marketdataapi_logical_expiry(tvb, pinfo, tree, offset);

    return offset;
}

/* Option Instrument Definition Message V17 */
static unsigned
dissect_coinbasederivatives_marketdataapi_option_instrument_definition_v17(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_coinbasederivatives_marketdataapi_instr_header(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_symbol(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_description(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_small_tick(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_large_tick(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_large_tick_threshold(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_strike_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_first_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_prior_settlement_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_settlement_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_underlying_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_group(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_status(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_definition_flags_v17(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_option_expiry_type(tvb, pinfo, tree, offset);
    offset = dissect_coinbasederivatives_marketdataapi_logical_expiry(tvb, pinfo, tree, offset);

    return offset;
}

/* Start Of Outright Instrument Snapshot Message V17 */
static unsigned
dissect_coinbasederivatives_marketdataapi_start_of_outright_instrument_snapshot_v17(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_marketdataapi_snapshot_seq_num(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_instr_seq_num(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_symbol(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_description(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_tick_size(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_currency(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_old_contract_size(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_order_count(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_first_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_group(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_status(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_contract_size(tvb, pinfo, tree, offset);
    offset = dissect_coinbasederivatives_marketdataapi_logical_expiry(tvb, pinfo, tree, offset);

    return offset;
}

/* Start Of Option Instrument Snapshot Message V17 */
static unsigned
dissect_coinbasederivatives_marketdataapi_start_of_option_instrument_snapshot_v17(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_marketdataapi_snapshot_seq_num(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_instr_seq_num(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_symbol(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_description(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_small_tick(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_large_tick(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_large_tick_threshold(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_strike_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_underlying_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_order_count(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_first_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_group(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_status(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_definition_flags_v17(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_option_expiry_type(tvb, pinfo, tree, offset);
    offset = dissect_coinbasederivatives_marketdataapi_logical_expiry(tvb, pinfo, tree, offset);

    return offset;
}

/* End Of Snapshot Message V17 */
static unsigned
dissect_coinbasederivatives_marketdataapi_end_of_snapshot_v17(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_marketdataapi_snapshot_seq_num(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trade_volume(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_indicative_open_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_day_open_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_close_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_low_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_high_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_vwap_price_optional(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_settlement_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trade_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trade_time(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_best_bid_implied_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_best_ask_implied_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_next_bid_implied_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_next_ask_implied_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_limit_down_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_limit_up_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trade_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_open_interest(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_best_bid_implied_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_best_ask_implied_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_next_bid_implied_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_next_ask_implied_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_prior_settlement_price_optional(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_definition_flags_v17(tvb, pinfo, tree, offset);

    return offset;
}

/* Outright Instrument Definition Message V13 */
static unsigned
dissect_coinbasederivatives_marketdataapi_outright_instrument_definition_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_coinbasederivatives_marketdataapi_instr_header(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_symbol(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_description(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_price_increment(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_currency(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_first_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_contract_size_v13(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_prior_settlement_price_optional(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_settlement_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_limit_down_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_limit_up_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_group(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_status(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_definition_flags_v13(tvb, pinfo, tree, offset);

    return offset;
}

/* Spread Instrument Definition Message V13 */
static unsigned
dissect_coinbasederivatives_marketdataapi_spread_instrument_definition_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_coinbasederivatives_marketdataapi_instr_header(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_symbol(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_description(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_price_increment(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_currency(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_first_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_contract_size_v13(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_prior_settlement_price_optional(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_settlement_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_limit_down_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_limit_up_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_group(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_status(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_leg_1_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_leg_2_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_spread_buy_convention(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_definition_flags_v13(tvb, pinfo, tree, offset);

    return offset;
}

/* Option Instrument Definition Message V13 */
static unsigned
dissect_coinbasederivatives_marketdataapi_option_instrument_definition_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_coinbasederivatives_marketdataapi_instr_header(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_symbol(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_description(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_small_tick(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_large_tick(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_large_tick_threshold(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_strike_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_first_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_prior_settlement_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_settlement_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_underlying_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_group(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_status(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_definition_flags_v13(tvb, pinfo, tree, offset);

    return offset;
}

/* Start Of Outright Instrument Snapshot Message V13 */
static unsigned
dissect_coinbasederivatives_marketdataapi_start_of_outright_instrument_snapshot_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_marketdataapi_snapshot_seq_num(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_instr_seq_num(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_symbol(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_description(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_price_increment(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_currency(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_contract_size_v13(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_order_count(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_first_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_group(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_status(tvb, pinfo, tree, offset);

    return offset;
}

/* Start Of Spread Instrument Snapshot Message V13 */
static unsigned
dissect_coinbasederivatives_marketdataapi_start_of_spread_instrument_snapshot_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_marketdataapi_snapshot_seq_num(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_instr_seq_num(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_symbol(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_description(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_price_increment(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_currency(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_contract_size_v13(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_order_count(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_first_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_group(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_status(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_leg_1_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_leg_2_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_spread_buy_convention(tvb, pinfo, tree, offset);

    return offset;
}

/* Start Of Option Instrument Snapshot Message V13 */
static unsigned
dissect_coinbasederivatives_marketdataapi_start_of_option_instrument_snapshot_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_marketdataapi_snapshot_seq_num(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_instr_seq_num(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_symbol(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_description(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_small_tick(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_large_tick(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_large_tick_threshold(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_strike_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_underlying_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_order_count(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_first_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_group(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_status(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_definition_flags_v13(tvb, pinfo, tree, offset);

    return offset;
}

/* End Of Snapshot Message V13 */
static unsigned
dissect_coinbasederivatives_marketdataapi_end_of_snapshot_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_marketdataapi_snapshot_seq_num(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trade_volume(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_indicative_open_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_day_open_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_close_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_low_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_high_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_vwap_price_optional(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_settlement_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trade_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trade_time(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_best_bid_implied_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_best_ask_implied_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_next_bid_implied_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_next_ask_implied_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_limit_down_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_limit_up_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trade_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_open_interest(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_best_bid_implied_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_best_ask_implied_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_next_bid_implied_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_next_ask_implied_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_prior_settlement_price_optional(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_definition_flags_v13(tvb, pinfo, tree, offset);

    return offset;
}

/* Outright Instrument Definition Message V12 */
static unsigned
dissect_coinbasederivatives_marketdataapi_outright_instrument_definition_v12(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_coinbasederivatives_marketdataapi_instr_header(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_symbol(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_description(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_price_increment(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_currency(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_first_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_contract_size_v13(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_prior_settlement_price_v12(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_settlement_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_limit_down_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_limit_up_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_group(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_status(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_definition_flags_v12(tvb, pinfo, tree, offset);

    return offset;
}

/* Spread Instrument Definition Message V12 */
static unsigned
dissect_coinbasederivatives_marketdataapi_spread_instrument_definition_v12(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_coinbasederivatives_marketdataapi_instr_header(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_symbol(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_description(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_price_increment(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_currency(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_first_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_contract_size_v13(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_prior_settlement_price_v12(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_settlement_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_limit_down_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_limit_up_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_group(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_status(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_leg_1_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_leg_2_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_spread_buy_convention(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_definition_flags_v12(tvb, pinfo, tree, offset);

    return offset;
}

/* Start Of Outright Instrument Snapshot Message V12 */
static unsigned
dissect_coinbasederivatives_marketdataapi_start_of_outright_instrument_snapshot_v12(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_marketdataapi_snapshot_seq_num(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_instr_seq_num(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_symbol(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_description(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_price_increment(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_currency(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_contract_size_v13(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_order_count(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_first_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_group(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_status(tvb, pinfo, tree, offset);

    return offset;
}

/* Start Of Spread Instrument Snapshot Message V12 */
static unsigned
dissect_coinbasederivatives_marketdataapi_start_of_spread_instrument_snapshot_v12(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_marketdataapi_snapshot_seq_num(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_instr_seq_num(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_symbol(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_description(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_price_increment(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_cfi_code(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_currency(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_contract_size_v13(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_order_count(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_first_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_session_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_product_group(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trading_status(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_leg_1_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_leg_2_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_spread_buy_convention(tvb, pinfo, tree, offset);

    return offset;
}

/* End Of Snapshot Message V12 */
static unsigned
dissect_coinbasederivatives_marketdataapi_end_of_snapshot_v12(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_marketdataapi_snapshot_seq_num(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_trade_volume(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_indicative_open_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_day_open_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_close_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_low_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_high_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_vwap_price_optional(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_settlement_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trade_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trade_time(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_best_bid_implied_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_best_ask_implied_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_next_bid_implied_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_next_ask_implied_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_limit_down_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_limit_up_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_last_trade_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_open_interest(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_best_bid_implied_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_best_ask_implied_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_next_bid_implied_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_next_ask_implied_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_prior_settlement_price_v12(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_marketdataapi_definition_flags_v12(tvb, pinfo, tree, offset);

    return offset;
}

/*
 * CoinbaseDerivatives MarketDataApi Parse Trees, a dispatch per distinct branch definition
 */

static const value_string coinbasederivatives_marketdataapi_messages[] = {
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OUTRIGHT_INSTRUMENT_DEFINITION, "Outright Instrument Definition Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_SPREAD_INSTRUMENT_DEFINITION, "Spread Instrument Definition Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OPTION_INSTRUMENT_DEFINITION, "Option Instrument Definition Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADING_STATUS_UPDATE, "Trading Status Update Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_PUT, "Order Put Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_DELETE, "Order Delete Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_IMPLIED_ORDER_UPDATE, "Implied Order Update Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_SUMMARY, "Trade Summary Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE, "Trade Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_AMEND, "Trade Amend Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_SPREAD_TRADE_AMEND, "Spread Trade Amend Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_BUST, "Trade Bust Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_MARKET_STAT, "Market Stat Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_SESSION_VOLUME, "Trade Session Volume Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OPEN_INTEREST, "Open Interest Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_FUNDING_RATE, "Funding Rate Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_OUTRIGHT_INSTRUMENT_SNAPSHOT, "Start Of Outright Instrument Snapshot Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_SPREAD_INSTRUMENT_SNAPSHOT, "Start Of Spread Instrument Snapshot Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_OPTION_INSTRUMENT_SNAPSHOT, "Start Of Option Instrument Snapshot Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_SNAPSHOT, "Order Snapshot Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_END_OF_SNAPSHOT, "End Of Snapshot Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_END_OF_CYCLE, "End Of Cycle Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REQUEST, "Retransmit Request Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REJECT, "Retransmit Reject Message" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_coinbasederivatives_marketdataapi_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OUTRIGHT_INSTRUMENT_DEFINITION:
        return dissect_coinbasederivatives_marketdataapi_outright_instrument_definition(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_SPREAD_INSTRUMENT_DEFINITION:
        return dissect_coinbasederivatives_marketdataapi_spread_instrument_definition(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OPTION_INSTRUMENT_DEFINITION:
        return dissect_coinbasederivatives_marketdataapi_option_instrument_definition(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADING_STATUS_UPDATE:
        return dissect_coinbasederivatives_marketdataapi_trading_status_update(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_PUT:
        return dissect_coinbasederivatives_marketdataapi_order_put(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_DELETE:
        return dissect_coinbasederivatives_marketdataapi_order_delete(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_IMPLIED_ORDER_UPDATE:
        return dissect_coinbasederivatives_marketdataapi_implied_order_update(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_SUMMARY:
        return dissect_coinbasederivatives_marketdataapi_trade_summary(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE:
        return dissect_coinbasederivatives_marketdataapi_trade(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_AMEND:
        return dissect_coinbasederivatives_marketdataapi_trade_amend(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_SPREAD_TRADE_AMEND:
        return dissect_coinbasederivatives_marketdataapi_spread_trade_amend(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_BUST:
        return dissect_coinbasederivatives_marketdataapi_trade_bust(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_MARKET_STAT:
        return dissect_coinbasederivatives_marketdataapi_market_stat(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_SESSION_VOLUME:
        return dissect_coinbasederivatives_marketdataapi_trade_session_volume(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OPEN_INTEREST:
        return dissect_coinbasederivatives_marketdataapi_open_interest(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_FUNDING_RATE:
        return dissect_coinbasederivatives_marketdataapi_funding_rate(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_OUTRIGHT_INSTRUMENT_SNAPSHOT:
        return dissect_coinbasederivatives_marketdataapi_start_of_outright_instrument_snapshot(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_SPREAD_INSTRUMENT_SNAPSHOT:
        return dissect_coinbasederivatives_marketdataapi_start_of_spread_instrument_snapshot(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_OPTION_INSTRUMENT_SNAPSHOT:
        return dissect_coinbasederivatives_marketdataapi_start_of_option_instrument_snapshot(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_SNAPSHOT:
        return dissect_coinbasederivatives_marketdataapi_order_snapshot(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_END_OF_SNAPSHOT:
        return dissect_coinbasederivatives_marketdataapi_end_of_snapshot(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_END_OF_CYCLE:
        return dissect_coinbasederivatives_marketdataapi_end_of_cycle(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REQUEST:
        return dissect_coinbasederivatives_marketdataapi_retransmit_request(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REJECT:
        return dissect_coinbasederivatives_marketdataapi_retransmit_reject(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string coinbasederivatives_marketdataapi_messages_v17[] = {
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OUTRIGHT_INSTRUMENT_DEFINITION, "Outright Instrument Definition Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_SPREAD_INSTRUMENT_DEFINITION, "Spread Instrument Definition Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OPTION_INSTRUMENT_DEFINITION, "Option Instrument Definition Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADING_STATUS_UPDATE, "Trading Status Update Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_PUT, "Order Put Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_DELETE, "Order Delete Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_IMPLIED_ORDER_UPDATE, "Implied Order Update Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_SUMMARY, "Trade Summary Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE, "Trade Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_AMEND, "Trade Amend Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_SPREAD_TRADE_AMEND, "Spread Trade Amend Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_BUST, "Trade Bust Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_MARKET_STAT, "Market Stat Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_SESSION_VOLUME, "Trade Session Volume Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OPEN_INTEREST, "Open Interest Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_OUTRIGHT_INSTRUMENT_SNAPSHOT, "Start Of Outright Instrument Snapshot Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_SPREAD_INSTRUMENT_SNAPSHOT, "Start Of Spread Instrument Snapshot Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_OPTION_INSTRUMENT_SNAPSHOT, "Start Of Option Instrument Snapshot Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_SNAPSHOT, "Order Snapshot Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_END_OF_SNAPSHOT, "End Of Snapshot Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_END_OF_CYCLE, "End Of Cycle Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REQUEST, "Retransmit Request Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REJECT, "Retransmit Reject Message" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_coinbasederivatives_marketdataapi_payload_v17(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OUTRIGHT_INSTRUMENT_DEFINITION:
        return dissect_coinbasederivatives_marketdataapi_outright_instrument_definition_v17(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_SPREAD_INSTRUMENT_DEFINITION:
        return dissect_coinbasederivatives_marketdataapi_spread_instrument_definition_v17(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OPTION_INSTRUMENT_DEFINITION:
        return dissect_coinbasederivatives_marketdataapi_option_instrument_definition_v17(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADING_STATUS_UPDATE:
        return dissect_coinbasederivatives_marketdataapi_trading_status_update(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_PUT:
        return dissect_coinbasederivatives_marketdataapi_order_put(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_DELETE:
        return dissect_coinbasederivatives_marketdataapi_order_delete(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_IMPLIED_ORDER_UPDATE:
        return dissect_coinbasederivatives_marketdataapi_implied_order_update(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_SUMMARY:
        return dissect_coinbasederivatives_marketdataapi_trade_summary(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE:
        return dissect_coinbasederivatives_marketdataapi_trade(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_AMEND:
        return dissect_coinbasederivatives_marketdataapi_trade_amend(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_SPREAD_TRADE_AMEND:
        return dissect_coinbasederivatives_marketdataapi_spread_trade_amend(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_BUST:
        return dissect_coinbasederivatives_marketdataapi_trade_bust(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_MARKET_STAT:
        return dissect_coinbasederivatives_marketdataapi_market_stat(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_SESSION_VOLUME:
        return dissect_coinbasederivatives_marketdataapi_trade_session_volume(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OPEN_INTEREST:
        return dissect_coinbasederivatives_marketdataapi_open_interest(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_OUTRIGHT_INSTRUMENT_SNAPSHOT:
        return dissect_coinbasederivatives_marketdataapi_start_of_outright_instrument_snapshot_v17(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_SPREAD_INSTRUMENT_SNAPSHOT:
        return dissect_coinbasederivatives_marketdataapi_start_of_spread_instrument_snapshot(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_OPTION_INSTRUMENT_SNAPSHOT:
        return dissect_coinbasederivatives_marketdataapi_start_of_option_instrument_snapshot_v17(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_SNAPSHOT:
        return dissect_coinbasederivatives_marketdataapi_order_snapshot(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_END_OF_SNAPSHOT:
        return dissect_coinbasederivatives_marketdataapi_end_of_snapshot_v17(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_END_OF_CYCLE:
        return dissect_coinbasederivatives_marketdataapi_end_of_cycle(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REQUEST:
        return dissect_coinbasederivatives_marketdataapi_retransmit_request(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REJECT:
        return dissect_coinbasederivatives_marketdataapi_retransmit_reject(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string coinbasederivatives_marketdataapi_messages_v13[] = {
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OUTRIGHT_INSTRUMENT_DEFINITION, "Outright Instrument Definition Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_SPREAD_INSTRUMENT_DEFINITION, "Spread Instrument Definition Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OPTION_INSTRUMENT_DEFINITION, "Option Instrument Definition Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADING_STATUS_UPDATE, "Trading Status Update Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_PUT, "Order Put Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_DELETE, "Order Delete Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_IMPLIED_ORDER_UPDATE, "Implied Order Update Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_SUMMARY, "Trade Summary Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE, "Trade Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_AMEND, "Trade Amend Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_SPREAD_TRADE_AMEND, "Spread Trade Amend Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_BUST, "Trade Bust Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_MARKET_STAT, "Market Stat Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_SESSION_VOLUME, "Trade Session Volume Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OPEN_INTEREST, "Open Interest Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_OUTRIGHT_INSTRUMENT_SNAPSHOT, "Start Of Outright Instrument Snapshot Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_SPREAD_INSTRUMENT_SNAPSHOT, "Start Of Spread Instrument Snapshot Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_OPTION_INSTRUMENT_SNAPSHOT, "Start Of Option Instrument Snapshot Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_SNAPSHOT, "Order Snapshot Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_END_OF_SNAPSHOT, "End Of Snapshot Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REQUEST, "Retransmit Request Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REJECT, "Retransmit Reject Message" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_coinbasederivatives_marketdataapi_payload_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OUTRIGHT_INSTRUMENT_DEFINITION:
        return dissect_coinbasederivatives_marketdataapi_outright_instrument_definition_v13(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_SPREAD_INSTRUMENT_DEFINITION:
        return dissect_coinbasederivatives_marketdataapi_spread_instrument_definition_v13(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OPTION_INSTRUMENT_DEFINITION:
        return dissect_coinbasederivatives_marketdataapi_option_instrument_definition_v13(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADING_STATUS_UPDATE:
        return dissect_coinbasederivatives_marketdataapi_trading_status_update(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_PUT:
        return dissect_coinbasederivatives_marketdataapi_order_put(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_DELETE:
        return dissect_coinbasederivatives_marketdataapi_order_delete(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_IMPLIED_ORDER_UPDATE:
        return dissect_coinbasederivatives_marketdataapi_implied_order_update(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_SUMMARY:
        return dissect_coinbasederivatives_marketdataapi_trade_summary(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE:
        return dissect_coinbasederivatives_marketdataapi_trade(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_AMEND:
        return dissect_coinbasederivatives_marketdataapi_trade_amend(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_SPREAD_TRADE_AMEND:
        return dissect_coinbasederivatives_marketdataapi_spread_trade_amend(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_BUST:
        return dissect_coinbasederivatives_marketdataapi_trade_bust(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_MARKET_STAT:
        return dissect_coinbasederivatives_marketdataapi_market_stat(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_SESSION_VOLUME:
        return dissect_coinbasederivatives_marketdataapi_trade_session_volume(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OPEN_INTEREST:
        return dissect_coinbasederivatives_marketdataapi_open_interest(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_OUTRIGHT_INSTRUMENT_SNAPSHOT:
        return dissect_coinbasederivatives_marketdataapi_start_of_outright_instrument_snapshot_v13(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_SPREAD_INSTRUMENT_SNAPSHOT:
        return dissect_coinbasederivatives_marketdataapi_start_of_spread_instrument_snapshot_v13(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_OPTION_INSTRUMENT_SNAPSHOT:
        return dissect_coinbasederivatives_marketdataapi_start_of_option_instrument_snapshot_v13(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_SNAPSHOT:
        return dissect_coinbasederivatives_marketdataapi_order_snapshot(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_END_OF_SNAPSHOT:
        return dissect_coinbasederivatives_marketdataapi_end_of_snapshot_v13(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REQUEST:
        return dissect_coinbasederivatives_marketdataapi_retransmit_request(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REJECT:
        return dissect_coinbasederivatives_marketdataapi_retransmit_reject(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string coinbasederivatives_marketdataapi_messages_v12[] = {
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OUTRIGHT_INSTRUMENT_DEFINITION, "Outright Instrument Definition Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_SPREAD_INSTRUMENT_DEFINITION, "Spread Instrument Definition Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADING_STATUS_UPDATE, "Trading Status Update Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_PUT, "Order Put Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_DELETE, "Order Delete Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_IMPLIED_ORDER_UPDATE, "Implied Order Update Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_SUMMARY, "Trade Summary Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE, "Trade Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_AMEND, "Trade Amend Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_SPREAD_TRADE_AMEND, "Spread Trade Amend Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_BUST, "Trade Bust Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_MARKET_STAT, "Market Stat Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_SESSION_VOLUME, "Trade Session Volume Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OPEN_INTEREST, "Open Interest Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_OUTRIGHT_INSTRUMENT_SNAPSHOT, "Start Of Outright Instrument Snapshot Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_SPREAD_INSTRUMENT_SNAPSHOT, "Start Of Spread Instrument Snapshot Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_SNAPSHOT, "Order Snapshot Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_END_OF_SNAPSHOT, "End Of Snapshot Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REQUEST, "Retransmit Request Message" },
    { COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REJECT, "Retransmit Reject Message" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_coinbasederivatives_marketdataapi_payload_v12(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OUTRIGHT_INSTRUMENT_DEFINITION:
        return dissect_coinbasederivatives_marketdataapi_outright_instrument_definition_v12(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_SPREAD_INSTRUMENT_DEFINITION:
        return dissect_coinbasederivatives_marketdataapi_spread_instrument_definition_v12(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADING_STATUS_UPDATE:
        return dissect_coinbasederivatives_marketdataapi_trading_status_update(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_PUT:
        return dissect_coinbasederivatives_marketdataapi_order_put(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_DELETE:
        return dissect_coinbasederivatives_marketdataapi_order_delete(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_IMPLIED_ORDER_UPDATE:
        return dissect_coinbasederivatives_marketdataapi_implied_order_update(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_SUMMARY:
        return dissect_coinbasederivatives_marketdataapi_trade_summary(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE:
        return dissect_coinbasederivatives_marketdataapi_trade(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_AMEND:
        return dissect_coinbasederivatives_marketdataapi_trade_amend(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_SPREAD_TRADE_AMEND:
        return dissect_coinbasederivatives_marketdataapi_spread_trade_amend(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_BUST:
        return dissect_coinbasederivatives_marketdataapi_trade_bust(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_MARKET_STAT:
        return dissect_coinbasederivatives_marketdataapi_market_stat(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_SESSION_VOLUME:
        return dissect_coinbasederivatives_marketdataapi_trade_session_volume(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OPEN_INTEREST:
        return dissect_coinbasederivatives_marketdataapi_open_interest(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_OUTRIGHT_INSTRUMENT_SNAPSHOT:
        return dissect_coinbasederivatives_marketdataapi_start_of_outright_instrument_snapshot_v12(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_SPREAD_INSTRUMENT_SNAPSHOT:
        return dissect_coinbasederivatives_marketdataapi_start_of_spread_instrument_snapshot_v12(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_SNAPSHOT:
        return dissect_coinbasederivatives_marketdataapi_order_snapshot(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_END_OF_SNAPSHOT:
        return dissect_coinbasederivatives_marketdataapi_end_of_snapshot_v12(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REQUEST:
        return dissect_coinbasederivatives_marketdataapi_retransmit_request(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REJECT:
        return dissect_coinbasederivatives_marketdataapi_retransmit_reject(tvb, pinfo, tree, offset);
    }

    return offset;
}

/* Show preference of the dispatched message */
static bool
coinbasederivatives_marketdataapi_show(uint32_t template_id)
{
    switch (template_id) {
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OUTRIGHT_INSTRUMENT_DEFINITION:
        return coinbasederivatives_marketdataapi_show_application_messages;
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_SPREAD_INSTRUMENT_DEFINITION:
        return coinbasederivatives_marketdataapi_show_application_messages;
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OPTION_INSTRUMENT_DEFINITION:
        return coinbasederivatives_marketdataapi_show_application_messages;
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADING_STATUS_UPDATE:
        return coinbasederivatives_marketdataapi_show_application_messages;
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_PUT:
        return coinbasederivatives_marketdataapi_show_application_messages;
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_DELETE:
        return coinbasederivatives_marketdataapi_show_application_messages;
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_IMPLIED_ORDER_UPDATE:
        return coinbasederivatives_marketdataapi_show_application_messages;
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_SUMMARY:
        return coinbasederivatives_marketdataapi_show_application_messages;
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE:
        return coinbasederivatives_marketdataapi_show_application_messages;
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_AMEND:
        return coinbasederivatives_marketdataapi_show_application_messages;
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_SPREAD_TRADE_AMEND:
        return coinbasederivatives_marketdataapi_show_application_messages;
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_BUST:
        return coinbasederivatives_marketdataapi_show_application_messages;
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_MARKET_STAT:
        return coinbasederivatives_marketdataapi_show_application_messages;
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_TRADE_SESSION_VOLUME:
        return coinbasederivatives_marketdataapi_show_application_messages;
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_OPEN_INTEREST:
        return coinbasederivatives_marketdataapi_show_application_messages;
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_FUNDING_RATE:
        return coinbasederivatives_marketdataapi_show_application_messages;
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_OUTRIGHT_INSTRUMENT_SNAPSHOT:
        return coinbasederivatives_marketdataapi_show_application_messages;
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_SPREAD_INSTRUMENT_SNAPSHOT:
        return coinbasederivatives_marketdataapi_show_application_messages;
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_START_OF_OPTION_INSTRUMENT_SNAPSHOT:
        return coinbasederivatives_marketdataapi_show_application_messages;
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_ORDER_SNAPSHOT:
        return coinbasederivatives_marketdataapi_show_application_messages;
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_END_OF_SNAPSHOT:
        return coinbasederivatives_marketdataapi_show_application_messages;
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_END_OF_CYCLE:
        return coinbasederivatives_marketdataapi_show_application_messages;
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REQUEST:
        return coinbasederivatives_marketdataapi_show_application_messages;
    case COINBASEDERIVATIVES_MARKETDATAAPI_TEMPLATE_ID_RETRANSMIT_REJECT:
        return coinbasederivatives_marketdataapi_show_application_messages;
    }

    return true;
}

typedef struct coinbasederivatives_marketdataapi_parse coinbasederivatives_marketdataapi_parse;

struct coinbasederivatives_marketdataapi_parse {
    const value_string *messages;
    unsigned (*dissect)(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
};

static const coinbasederivatives_marketdataapi_parse coinbasederivatives_marketdataapi_parse_v19 = { coinbasederivatives_marketdataapi_messages, dissect_coinbasederivatives_marketdataapi_payload };
static const coinbasederivatives_marketdataapi_parse coinbasederivatives_marketdataapi_parse_v17 = { coinbasederivatives_marketdataapi_messages_v17, dissect_coinbasederivatives_marketdataapi_payload_v17 };
static const coinbasederivatives_marketdataapi_parse coinbasederivatives_marketdataapi_parse_v13 = { coinbasederivatives_marketdataapi_messages_v13, dissect_coinbasederivatives_marketdataapi_payload_v13 };
static const coinbasederivatives_marketdataapi_parse coinbasederivatives_marketdataapi_parse_v12 = { coinbasederivatives_marketdataapi_messages_v12, dissect_coinbasederivatives_marketdataapi_payload_v12 };

/* Parse tree of the selected version */
static const coinbasederivatives_marketdataapi_parse *
coinbasederivatives_marketdataapi_parse_for(int version)
{
    switch (version) {
    case COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_7:
        return &coinbasederivatives_marketdataapi_parse_v17;
    case COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_3:
        return &coinbasederivatives_marketdataapi_parse_v13;
    case COINBASEDERIVATIVES_MARKETDATAAPI_VERSION_1_2:
        return &coinbasederivatives_marketdataapi_parse_v12;
    default:
        return &coinbasederivatives_marketdataapi_parse_v19;
    }
}

/* Packet Header */
static unsigned
dissect_coinbasederivatives_marketdataapi_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_tree *header = proto_tree_add_subtree(tree, tvb, offset, COINBASEDERIVATIVES_MARKETDATAAPI_HEADER_SIZE,
        ett_coinbasederivatives_marketdataapi_header, NULL, "Packet Header");

    offset = parse_coinbasederivatives_marketdataapi_sending_time(tvb, pinfo, header, offset);
    offset = parse_coinbasederivatives_marketdataapi_seq_num(tvb, pinfo, header, offset);
    offset = parse_coinbasederivatives_marketdataapi_channel_id(tvb, pinfo, header, offset);
    offset = parse_coinbasederivatives_marketdataapi_packet_flags(tvb, pinfo, header, offset);
    offset = parse_coinbasederivatives_marketdataapi_message_count(tvb, pinfo, header, offset);
    offset = parse_coinbasederivatives_marketdataapi_snapshot_instrument_id(tvb, pinfo, header, offset);

    return offset;
}

/* One length prefixed message, returns the consumed size */
static unsigned
dissect_coinbasederivatives_marketdataapi_message(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const coinbasederivatives_marketdataapi_parse *parse)
{
    uint32_t frame_length = tvb_get_letohs(tvb, offset);
    uint32_t template_id = tvb_get_letohs(tvb, offset + 4);

    const char *name = val_to_str(pinfo->pool, template_id, parse->messages, "Unknown (%u)");

    proto_tree *message = tree;

    if (coinbasederivatives_marketdataapi_show(template_id)) {
        message = proto_tree_add_subtree(tree, tvb, offset, frame_length, ett_coinbasederivatives_marketdataapi_message, NULL, name);
    }

    unsigned position = offset;

    position = dissect_coinbasederivatives_marketdataapi_message_header(tvb, pinfo, message, position);

    position = parse->dissect(tvb, pinfo, message, position, template_id);

    /* Padding: Udp sbe alignment padding */
    uint32_t padding = frame_length - (uint32_t)(position - offset);

    if (padding > 0) {
        if (coinbasederivatives_marketdataapi_show_padding) {
            proto_tree_add_item(message, hf_coinbasederivatives_marketdataapi_padding, tvb, position, padding, ENC_NA);
        }
        position += padding;
    }

    /* The parsed fields must account for the declared length exactly */
    if (position != offset + frame_length) {
        expert_add_info(pinfo, message, &ei_coinbasederivatives_marketdataapi_length);
    }

    /* A message of no length would be read again from the same place: the packet ends here */
    if (frame_length == 0) {
        return tvb_reported_length(tvb) - offset;
    }

    return frame_length;
}

/* Counted messages, returns the position after the last message */
static unsigned
dissect_coinbasederivatives_marketdataapi_messages(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t count, const coinbasederivatives_marketdataapi_parse *parse)
{
    for (uint32_t index = 0; index < count; index++) {
        offset += dissect_coinbasederivatives_marketdataapi_message(tvb, pinfo, tree, offset, parse);
    }

    return offset;
}

/* Packet: header then counted messages */
static int
dissect_coinbasederivatives_marketdataapi(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    col_set_str(pinfo->cinfo, COL_PROTOCOL, "COINBASEDERIVATIVES/MARKETDATAAPI");
    col_clear(pinfo->cinfo, COL_INFO);

    proto_item *item = proto_tree_add_item(tree, proto_coinbasederivatives_marketdataapi, tvb, 0, -1, ENC_NA);
    proto_tree *packet = proto_item_add_subtree(item, ett_coinbasederivatives_marketdataapi);

    const coinbasederivatives_marketdataapi_endpoint *endpoint = coinbasederivatives_marketdataapi_endpoint_of(pinfo);

    uint32_t count = tvb_get_uint8(tvb, 19);
    uint64_t seconds = tvb_get_letoh64(tvb, 0) / UINT64_C(1000000000);
    int declared = -1;

    if (tvb_captured_length(tvb) >= 34) {
        declared = (int)tvb_get_letohs(tvb, 32);
    }
    int version = coinbasederivatives_marketdataapi_version(seconds, declared);

    proto_item_append_text(item, " %s", coinbasederivatives_marketdataapi_version_name(version));

    if (endpoint != NULL) {
        proto_item_append_text(item, ", %s", endpoint->name);
    }

    const coinbasederivatives_marketdataapi_parse *parse = coinbasederivatives_marketdataapi_parse_for(version);
    unsigned position = dissect_coinbasederivatives_marketdataapi_header(tvb, pinfo, packet, 0);

    col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u SBE %s", count, plurality(count, "Message", "Messages"));

    position = dissect_coinbasederivatives_marketdataapi_messages(tvb, pinfo, packet, position, count, parse);

    return (int)position;
}

/* The fewest bytes any frame of the protocol holds, a header without messages */
#define COINBASEDERIVATIVES_MARKETDATAAPI_MINIMUM_SIZE 24

/* The frame was sent to an endpoint the feed is published on, which
   tells this feed from others sharing the encoding */
static bool
coinbasederivatives_marketdataapi_heur_endpoint(packet_info *pinfo)
{
    return coinbasederivatives_marketdataapi_endpoint_of(pinfo) != NULL;
}

/* Does the frame pass every test of Packet? */
static bool
coinbasederivatives_marketdataapi_heur_accepts(tvbuff_t *tvb _U_, packet_info *pinfo)
{
    if (!coinbasederivatives_marketdataapi_heur_endpoint(pinfo)) {
        return false;
    }

    return true;
}

/* Recognize the protocol by the published endpoint it was sent to */
static bool
dissect_coinbasederivatives_marketdataapi_heur(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    if (tvb_captured_length(tvb) < COINBASEDERIVATIVES_MARKETDATAAPI_MINIMUM_SIZE) {
        return false;
    }

    if (!coinbasederivatives_marketdataapi_heur_accepts(tvb, pinfo)) {
        return false;
    }

    dissect_coinbasederivatives_marketdataapi(tvb, pinfo, tree, data);

    return true;
}

/*
 * CoinbaseDerivatives MarketDataApi Registration
 */

void
proto_register_coinbasederivatives_marketdataapi(void)
{
    static hf_register_info hf[] = {

        /* Fields */
        { &hf_coinbasederivatives_marketdataapi_active_instrument_count,
            { "Active Instrument Count",
              "coinbasederivatives.marketdataapi.activeinstrumentcount",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "activeInstrumentCount",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_aggressor_order_id,
            { "Aggressor Order Id",
              "coinbasederivatives.marketdataapi.aggressororderid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "aggressorOrderId",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_aggressor_receive_time,
            { "Aggressor Receive Time",
              "coinbasederivatives.marketdataapi.aggressorreceivetime",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "aggressorReceiveTime",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_begin_seq_num,
            { "Begin Seq Num",
              "coinbasederivatives.marketdataapi.beginseqnum",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "beginSeqNum",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_best_ask_implied_price,
            { "Best Ask Implied Price",
              "coinbasederivatives.marketdataapi.bestaskimpliedprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "bestAskImpliedPrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_best_ask_implied_qty,
            { "Best Ask Implied Qty",
              "coinbasederivatives.marketdataapi.bestaskimpliedqty",
              FT_INT32,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_nullable_int32_minus2147483648),
              0x0,
              "bestAskImpliedQty",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_best_bid_implied_price,
            { "Best Bid Implied Price",
              "coinbasederivatives.marketdataapi.bestbidimpliedprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "bestBidImpliedPrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_best_bid_implied_qty,
            { "Best Bid Implied Qty",
              "coinbasederivatives.marketdataapi.bestbidimpliedqty",
              FT_INT32,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_nullable_int32_minus2147483648),
              0x0,
              "bestBidImpliedQty",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_best_price,
            { "Best Price",
              "coinbasederivatives.marketdataapi.bestprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "bestPrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_best_qty,
            { "Best Qty",
              "coinbasederivatives.marketdataapi.bestqty",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "bestQty",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_block_length,
            { "Block Length",
              "coinbasederivatives.marketdataapi.blocklength",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Length of message body excluding this header and any repeating groups or variable-length fields",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_buy_order_id,
            { "Buy Order Id",
              "coinbasederivatives.marketdataapi.buyorderid",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_nullable_int64_minus9223372036854775808),
              0x0,
              "buyOrderId",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_cfi_code,
            { "Cfi Code",
              "coinbasederivatives.marketdataapi.cficode",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "cfiCode",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_channel_id,
            { "Channel Id",
              "coinbasederivatives.marketdataapi.channelid",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Channel identifier for product/instrument set",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_close_price,
            { "Close Price",
              "coinbasederivatives.marketdataapi.closeprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "closePrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_contract_size,
            { "Contract Size",
              "coinbasederivatives.marketdataapi.contractsize",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_8_64),
              0x0,
              "contractSize",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_contract_size_v13,
            { "Contract Size",
              "coinbasederivatives.marketdataapi.contractsize",
              FT_INT32,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_8_32),
              0x0,
              "contractSize",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_correlation_id,
            { "Correlation Id",
              "coinbasederivatives.marketdataapi.correlationid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "correlationId",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_currency,
            { "Currency",
              "coinbasederivatives.marketdataapi.currency",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Currency used for price",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_day_of_month,
            { "Day Of Month",
              "coinbasederivatives.marketdataapi.dayofmonth",
              FT_INT16,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_nullable_int32_0),
              0x0,
              "dayOfMonth",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_day_open_price,
            { "Day Open Price",
              "coinbasederivatives.marketdataapi.dayopenprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "dayOpenPrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_deepest_price,
            { "Deepest Price",
              "coinbasederivatives.marketdataapi.deepestprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64),
              0x0,
              "deepestPrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_description,
            { "Description",
              "coinbasederivatives.marketdataapi.description",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Instrument name",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_details,
            { "Details",
              "coinbasederivatives.marketdataapi.details",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Retransmit reject reason in text",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_fair_value,
            { "Fair Value",
              "coinbasederivatives.marketdataapi.fairvalue",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64),
              0x0,
              "fairValue",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_fair_value_limit,
            { "Fair Value Limit",
              "coinbasederivatives.marketdataapi.fairvaluelimit",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "fairValueLimit",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_fair_value_optional,
            { "Fair Value Optional",
              "coinbasederivatives.marketdataapi.fairvalueoptional",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "fairValue",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_final_funding_rate,
            { "Final Funding Rate",
              "coinbasederivatives.marketdataapi.finalfundingrate",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "finalFundingRate",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_final_funding_rate_timestamp,
            { "Final Funding Rate Timestamp",
              "coinbasederivatives.marketdataapi.finalfundingratetimestamp",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "finalFundingRateTimestamp",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_final_futures_mark_price,
            { "Final Futures Mark Price",
              "coinbasederivatives.marketdataapi.finalfuturesmarkprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "finalFuturesMarkPrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_first_trading_session_date,
            { "First Trading Session Date",
              "coinbasederivatives.marketdataapi.firsttradingsessiondate",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "firstTradingSessionDate",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_frame_length,
            { "Frame Length",
              "coinbasederivatives.marketdataapi.framelength",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Total message size in bytes including this header",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_funding_interval_minutes,
            { "Funding Interval Minutes",
              "coinbasederivatives.marketdataapi.fundingintervalminutes",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "fundingIntervalMinutes",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_funding_rate,
            { "Funding Rate",
              "coinbasederivatives.marketdataapi.fundingrate",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64),
              0x0,
              "fundingRate",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_futures_mark_price,
            { "Futures Mark Price",
              "coinbasederivatives.marketdataapi.futuresmarkprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64),
              0x0,
              "futuresMarkPrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_futures_mark_price_optional,
            { "Futures Mark Price Optional",
              "coinbasederivatives.marketdataapi.futuresmarkpriceoptional",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "futuresMarkPrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_high_price,
            { "High Price",
              "coinbasederivatives.marketdataapi.highprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "highPrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_indicative_open_price,
            { "Indicative Open Price",
              "coinbasederivatives.marketdataapi.indicativeopenprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "indicativeOpenPrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_instr_seq_num,
            { "Instr Seq Num",
              "coinbasederivatives.marketdataapi.instrseqnum",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "instrSeqNum",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_instrument_flags,
            { "Instrument Flags",
              "coinbasederivatives.marketdataapi.instrumentflags",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0x0,
              "Bitset marking where the transaction begins and ends: 0x01 start of transaction, 0x02 end of transaction, 0x04 clear book",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_instrument_id,
            { "Instrument Id",
              "coinbasederivatives.marketdataapi.instrumentid",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "instrumentId",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_instrument_side,
            { "Instrument Side",
              "coinbasederivatives.marketdataapi.instrumentside",
              FT_INT8,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_instrument_side),
              0x0,
              "1 buy, -1 sell, 0 opening fill, and -128 where side does not apply to the message",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_large_tick,
            { "Large Tick",
              "coinbasederivatives.marketdataapi.largetick",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64),
              0x0,
              "largeTick",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_large_tick_threshold,
            { "Large Tick Threshold",
              "coinbasederivatives.marketdataapi.largetickthreshold",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64),
              0x0,
              "largeTickThreshold",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_last_instr_seq_num,
            { "Last Instr Seq Num",
              "coinbasederivatives.marketdataapi.lastinstrseqnum",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "lastInstrSeqNum",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_last_trade_price,
            { "Last Trade Price",
              "coinbasederivatives.marketdataapi.lasttradeprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "lastTradePrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_last_trade_qty,
            { "Last Trade Qty",
              "coinbasederivatives.marketdataapi.lasttradeqty",
              FT_INT32,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_nullable_int32_minus2147483648),
              0x0,
              "lastTradeQty",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_last_trade_time,
            { "Last Trade Time",
              "coinbasederivatives.marketdataapi.lasttradetime",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "lastTradeTime",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_last_trading_session_date,
            { "Last Trading Session Date",
              "coinbasederivatives.marketdataapi.lasttradingsessiondate",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "lastTradingSessionDate",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_leg_1_instrument_id,
            { "Leg 1 Instrument Id",
              "coinbasederivatives.marketdataapi.leg1instrumentid",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "leg1InstrumentId",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_leg_2_instrument_id,
            { "Leg 2 Instrument Id",
              "coinbasederivatives.marketdataapi.leg2instrumentid",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "leg2InstrumentId",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_limit_down_price,
            { "Limit Down Price",
              "coinbasederivatives.marketdataapi.limitdownprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64),
              0x0,
              "limitDownPrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_limit_up_price,
            { "Limit Up Price",
              "coinbasederivatives.marketdataapi.limitupprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64),
              0x0,
              "limitUpPrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_low_price,
            { "Low Price",
              "coinbasederivatives.marketdataapi.lowprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "lowPrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_match_id,
            { "Match Id",
              "coinbasederivatives.marketdataapi.matchid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "matchId",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_message_count,
            { "Message Count",
              "coinbasederivatives.marketdataapi.messagecount",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0x0,
              "messageCount",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_month,
            { "Month",
              "coinbasederivatives.marketdataapi.month",
              FT_INT16,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_nullable_int32_0),
              0x0,
              NULL,
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_new_leg_1_price,
            { "New Leg 1 Price",
              "coinbasederivatives.marketdataapi.newleg1price",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64),
              0x0,
              "newLeg1Price",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_new_leg_2_price,
            { "New Leg 2 Price",
              "coinbasederivatives.marketdataapi.newleg2price",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64),
              0x0,
              "newLeg2Price",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_new_price,
            { "New Price",
              "coinbasederivatives.marketdataapi.newprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64),
              0x0,
              "newPrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_next_ask_implied_price,
            { "Next Ask Implied Price",
              "coinbasederivatives.marketdataapi.nextaskimpliedprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "nextAskImpliedPrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_next_ask_implied_qty,
            { "Next Ask Implied Qty",
              "coinbasederivatives.marketdataapi.nextaskimpliedqty",
              FT_INT32,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_nullable_int32_minus2147483648),
              0x0,
              "nextAskImpliedQty",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_next_bid_implied_price,
            { "Next Bid Implied Price",
              "coinbasederivatives.marketdataapi.nextbidimpliedprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "nextBidImpliedPrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_next_bid_implied_qty,
            { "Next Bid Implied Qty",
              "coinbasederivatives.marketdataapi.nextbidimpliedqty",
              FT_INT32,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_nullable_int32_minus2147483648),
              0x0,
              "nextBidImpliedQty",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_next_price,
            { "Next Price",
              "coinbasederivatives.marketdataapi.nextprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "nextPrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_next_qty,
            { "Next Qty",
              "coinbasederivatives.marketdataapi.nextqty",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "nextQty",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_old_contract_size,
            { "Old Contract Size",
              "coinbasederivatives.marketdataapi.oldcontractsize",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "oldContractSize",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_old_leg_1_price,
            { "Old Leg 1 Price",
              "coinbasederivatives.marketdataapi.oldleg1price",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64),
              0x0,
              "oldLeg1Price",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_old_leg_2_price,
            { "Old Leg 2 Price",
              "coinbasederivatives.marketdataapi.oldleg2price",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64),
              0x0,
              "oldLeg2Price",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_old_price,
            { "Old Price",
              "coinbasederivatives.marketdataapi.oldprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64),
              0x0,
              "oldPrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_open_interest,
            { "Open Interest",
              "coinbasederivatives.marketdataapi.openinterest",
              FT_INT32,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_nullable_int32_minus2147483648),
              0x0,
              "openInterest",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_option_expiry_type,
            { "Option Expiry Type",
              "coinbasederivatives.marketdataapi.optionexpirytype",
              FT_INT8,
              BASE_DEC,
              VALS(coinbasederivatives_marketdataapi_option_expiry_type_vals),
              0x0,
              "optionExpiryType",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_order_count,
            { "Order Count",
              "coinbasederivatives.marketdataapi.ordercount",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "orderCount",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_order_id,
            { "Order Id",
              "coinbasederivatives.marketdataapi.orderid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "orderId",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_padding,
            { "Padding",
              "coinbasederivatives.marketdataapi.padding",
              FT_BYTES,
              BASE_NONE,
              NULL,
              0x0,
              "Udp sbe alignment padding",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_predicted_funding_rate,
            { "Predicted Funding Rate",
              "coinbasederivatives.marketdataapi.predictedfundingrate",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "predictedFundingRate",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_price,
            { "Price",
              "coinbasederivatives.marketdataapi.price",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64),
              0x0,
              "Price encoded with 9 decimal places",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_price_increment,
            { "Price Increment",
              "coinbasederivatives.marketdataapi.priceincrement",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64),
              0x0,
              "priceIncrement",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_prior_settlement_price,
            { "Prior Settlement Price",
              "coinbasederivatives.marketdataapi.priorsettlementprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64),
              0x0,
              "priorSettlementPrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_prior_settlement_price_v12,
            { "Prior Settlement Price",
              "coinbasederivatives.marketdataapi.priorsettlementprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "priorSettlementPrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_prior_settlement_price_optional,
            { "Prior Settlement Price Optional",
              "coinbasederivatives.marketdataapi.priorsettlementpriceoptional",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "priorSettlementPrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_product_code,
            { "Product Code",
              "coinbasederivatives.marketdataapi.productcode",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "productCode",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_product_group,
            { "Product Group",
              "coinbasederivatives.marketdataapi.productgroup",
              FT_INT8,
              BASE_DEC,
              VALS(coinbasederivatives_marketdataapi_product_group_vals),
              0x0,
              "productGroup",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_product_id,
            { "Product Id",
              "coinbasederivatives.marketdataapi.productid",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "productId",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_quantity,
            { "Quantity",
              "coinbasederivatives.marketdataapi.quantity",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "Quantity encoded with 0 decimal places",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_reason,
            { "Reason",
              "coinbasederivatives.marketdataapi.reason",
              FT_INT8,
              BASE_DEC,
              VALS(coinbasederivatives_marketdataapi_reason_vals),
              0x0,
              "Why the retransmit was rejected: 1 sequence too low, 2 sequence too high, 3 rate limit exceeded, 4 other error",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_reserved,
            { "Reserved",
              "coinbasederivatives.marketdataapi.reserved",
              FT_INT16,
              BASE_DEC,
              NULL,
              0x0,
              "Two bytes of padding, reserved for future use",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_retry_delay_nanos,
            { "Retry Delay Nanos",
              "coinbasederivatives.marketdataapi.retrydelaynanos",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "retryDelayNanos",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_schema_id,
            { "Schema Id",
              "coinbasederivatives.marketdataapi.schemaid",
              FT_UINT16,
              BASE_DEC,
              VALS(coinbasederivatives_marketdataapi_schema_id_vals),
              0x0,
              "Identifier of the schema publishing the message",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_sell_order_id,
            { "Sell Order Id",
              "coinbasederivatives.marketdataapi.sellorderid",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_nullable_int64_minus9223372036854775808),
              0x0,
              "sellOrderId",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_sending_time,
            { "Sending Time",
              "coinbasederivatives.marketdataapi.sendingtime",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "Nanoseconds since Unix epoch",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_seq_num,
            { "Seq Num",
              "coinbasederivatives.marketdataapi.seqnum",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "Sequence number of first message in packet",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_settlement_price,
            { "Settlement Price",
              "coinbasederivatives.marketdataapi.settlementprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "settlementPrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_small_tick,
            { "Small Tick",
              "coinbasederivatives.marketdataapi.smalltick",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64),
              0x0,
              "smallTick",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_snapshot_instrument_id,
            { "Snapshot Instrument Id",
              "coinbasederivatives.marketdataapi.snapshotinstrumentid",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "Instrument id of messages in snapshot packet (not used for incrementals)",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_snapshot_seq_num,
            { "Snapshot Seq Num",
              "coinbasederivatives.marketdataapi.snapshotseqnum",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "snapshotSeqNum",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_spot_mark_price,
            { "Spot Mark Price",
              "coinbasederivatives.marketdataapi.spotmarkprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64),
              0x0,
              "spotMarkPrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_spot_mark_price_optional,
            { "Spot Mark Price Optional",
              "coinbasederivatives.marketdataapi.spotmarkpriceoptional",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "spotMarkPrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_spread_buy_convention,
            { "Spread Buy Convention",
              "coinbasederivatives.marketdataapi.spreadbuyconvention",
              FT_INT8,
              BASE_DEC,
              VALS(coinbasederivatives_marketdataapi_spread_buy_convention_vals),
              0x0,
              "spreadBuyConvention",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_stat_type,
            { "Stat Type",
              "coinbasederivatives.marketdataapi.stattype",
              FT_CHAR,
              BASE_HEX,
              VALS(coinbasederivatives_marketdataapi_stat_type_vals),
              0x0,
              "statType",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_strike_price,
            { "Strike Price",
              "coinbasederivatives.marketdataapi.strikeprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64),
              0x0,
              "strikePrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_symbol,
            { "Symbol",
              "coinbasederivatives.marketdataapi.symbol",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Instrument name or symbol",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_template_id,
            { "Template Id",
              "coinbasederivatives.marketdataapi.templateid",
              FT_UINT16,
              BASE_DEC,
              VALS(coinbasederivatives_marketdataapi_template_id_vals),
              0x0,
              "Template ID used to encode the message",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_tick_size,
            { "Tick Size",
              "coinbasederivatives.marketdataapi.ticksize",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64),
              0x0,
              "tickSize",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_trade_volume,
            { "Trade Volume",
              "coinbasederivatives.marketdataapi.tradevolume",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "tradeVolume",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_trading_session_date,
            { "Trading Session Date",
              "coinbasederivatives.marketdataapi.tradingsessiondate",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "tradingSessionDate",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_trading_status,
            { "Trading Status",
              "coinbasederivatives.marketdataapi.tradingstatus",
              FT_INT8,
              BASE_DEC,
              VALS(coinbasederivatives_marketdataapi_trading_status_vals),
              0x0,
              "tradingStatus",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_transact_time,
            { "Transact Time",
              "coinbasederivatives.marketdataapi.transacttime",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "transactTime",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_underlying_instrument_id,
            { "Underlying Instrument Id",
              "coinbasederivatives.marketdataapi.underlyinginstrumentid",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "underlyingInstrumentId",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_version,
            { "Version",
              "coinbasederivatives.marketdataapi.version",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Schema version",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_vwap_price,
            { "Vwap Price",
              "coinbasederivatives.marketdataapi.vwapprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64),
              0x0,
              "vwapPrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_vwap_price_optional,
            { "Vwap Price Optional",
              "coinbasederivatives.marketdataapi.vwappriceoptional",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_decimal_9_64_nullable),
              0x0,
              "vwapPrice",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_week_of_month,
            { "Week Of Month",
              "coinbasederivatives.marketdataapi.weekofmonth",
              FT_INT16,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_nullable_int32_0),
              0x0,
              "weekOfMonth",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_year,
            { "Year",
              "coinbasederivatives.marketdataapi.year",
              FT_INT16,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_marketdataapi_format_nullable_int32_0),
              0x0,
              NULL,
              HFILL } },

        /* Bit Fields */
        { &hf_coinbasederivatives_marketdataapi_funding_rate_applicable,
            { "Funding Rate Applicable",
              "coinbasederivatives.marketdataapi.fundingrateapplicable",
              FT_BOOLEAN,
              16,
              NULL,
              0x10,
              "fundingRateApplicable",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_incremental_update,
            { "Incremental Update",
              "coinbasederivatives.marketdataapi.incrementalupdate",
              FT_BOOLEAN,
              8,
              NULL,
              0x01,
              "Incremental update packet indicator (Bit 0)",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_is_announced,
            { "Is Announced",
              "coinbasederivatives.marketdataapi.isannounced",
              FT_BOOLEAN,
              16,
              NULL,
              0x02,
              "isAnnounced",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_is_call,
            { "Is Call",
              "coinbasederivatives.marketdataapi.iscall",
              FT_BOOLEAN,
              16,
              NULL,
              0x04,
              "isCall",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_is_final,
            { "Is Final",
              "coinbasederivatives.marketdataapi.isfinal",
              FT_BOOLEAN,
              8,
              NULL,
              0x01,
              "isFinal",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_is_prior_settlement_theoretical,
            { "Is Prior Settlement Theoretical",
              "coinbasederivatives.marketdataapi.ispriorsettlementtheoretical",
              FT_BOOLEAN,
              16,
              NULL,
              0x01,
              "isPriorSettlementTheoretical",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_is_strike_delisted,
            { "Is Strike Delisted",
              "coinbasederivatives.marketdataapi.isstrikedelisted",
              FT_BOOLEAN,
              16,
              NULL,
              0x08,
              "isStrikeDelisted",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_reserved_2_to_16,
            { "Reserved 2 To 16",
              "coinbasederivatives.marketdataapi.reserved2to16",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0xFFFE,
              "15 reserved bits",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_reserved_2_to_8,
            { "Reserved 2 To 8",
              "coinbasederivatives.marketdataapi.reserved2to8",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0xFE,
              "7 reserved bits",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_reserved_4_to_16,
            { "Reserved 4 To 16",
              "coinbasederivatives.marketdataapi.reserved4to16",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0xFFF8,
              "13 reserved bits",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_reserved_5_to_16,
            { "Reserved 5 To 16",
              "coinbasederivatives.marketdataapi.reserved5to16",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0xFFF0,
              "12 reserved bits",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_reserved_6_to_16,
            { "Reserved 6 To 16",
              "coinbasederivatives.marketdataapi.reserved6to16",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0xFFE0,
              "11 reserved bits",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_reserved_bits,
            { "Reserved Bits",
              "coinbasederivatives.marketdataapi.reservedbits",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0xF8,
              "Bits reserved for future use",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_retransmit,
            { "Retransmit",
              "coinbasederivatives.marketdataapi.retransmit",
              FT_BOOLEAN,
              8,
              NULL,
              0x04,
              "Retransmit packet indicator (Bit 2)",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_snapshot,
            { "Snapshot",
              "coinbasederivatives.marketdataapi.snapshot",
              FT_BOOLEAN,
              8,
              NULL,
              0x02,
              "Snapshot packet indicator (Bit 1)",
              HFILL } },

        /* Bitfields */
        { &hf_coinbasederivatives_marketdataapi_packet_flags,
            { "Packet Flags",
              "coinbasederivatives.marketdataapi.packetflags",
              FT_UINT8,
              BASE_HEX,
              NULL,
              0x0,
              "Uint8 bit set carrying the packet type (INCREMENTAL_UPDATE / SNAPSHOT / RETRANSMIT)",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_definition_flags,
            { "Definition Flags",
              "coinbasederivatives.marketdataapi.definitionflags",
              FT_UINT16,
              BASE_HEX,
              NULL,
              0x0,
              "InstrumentDefinitionFlags bit set",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_flags,
            { "Flags",
              "coinbasederivatives.marketdataapi.flags",
              FT_UINT8,
              BASE_HEX,
              NULL,
              0x0,
              "FundingRateFlags bit set",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_definition_flags_v17,
            { "Definition Flags",
              "coinbasederivatives.marketdataapi.definitionflags",
              FT_UINT16,
              BASE_HEX,
              NULL,
              0x0,
              "InstrumentDefinitionFlags bit set",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_definition_flags_v13,
            { "Definition Flags",
              "coinbasederivatives.marketdataapi.definitionflags",
              FT_UINT16,
              BASE_HEX,
              NULL,
              0x0,
              "InstrumentDefinitionFlags bit set",
              HFILL } },
        { &hf_coinbasederivatives_marketdataapi_definition_flags_v12,
            { "Definition Flags",
              "coinbasederivatives.marketdataapi.definitionflags",
              FT_UINT16,
              BASE_HEX,
              NULL,
              0x0,
              "InstrumentDefinitionFlags bit set",
              HFILL } },
    };

    static int *ett[] = {
        &ett_coinbasederivatives_marketdataapi,
        &ett_coinbasederivatives_marketdataapi_header,
        &ett_coinbasederivatives_marketdataapi_message,
        &ett_coinbasederivatives_marketdataapi_packet_flags,
        &ett_coinbasederivatives_marketdataapi_definition_flags,
        &ett_coinbasederivatives_marketdataapi_flags,
        &ett_coinbasederivatives_marketdataapi_definition_flags_v17,
        &ett_coinbasederivatives_marketdataapi_definition_flags_v13,
        &ett_coinbasederivatives_marketdataapi_definition_flags_v12,
        &ett_coinbasederivatives_marketdataapi_message_header,
        &ett_coinbasederivatives_marketdataapi_instr_header,
        &ett_coinbasederivatives_marketdataapi_logical_expiry,
    };

    static ei_register_info ei[] = {
        { &ei_coinbasederivatives_marketdataapi_length,
            { "coinbasederivatives.marketdataapi.length.invalid",
              PI_MALFORMED,
              PI_ERROR,
              "Message length does not account for the parsed fields",
              EXPFILL } },
    };

    proto_coinbasederivatives_marketdataapi = proto_register_protocol("CoinbaseDerivatives MarketDataApi", "COINBASEDERIVATIVES/MARKETDATAAPI", "coinbasederivatives.marketdataapi");

    proto_register_field_array(proto_coinbasederivatives_marketdataapi, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    expert_module_t *expert_coinbasederivatives_marketdataapi = expert_register_protocol(proto_coinbasederivatives_marketdataapi);
    expert_register_field_array(expert_coinbasederivatives_marketdataapi, ei, array_length(ei));

    module_t *preferences = prefs_register_protocol(proto_coinbasederivatives_marketdataapi, NULL);

    prefs_register_enum_preference(
        preferences,
        "version",
        "Protocol version",
        "Version used when dissecting, Automatic selects by the packet send time",
        &coinbasederivatives_marketdataapi_pref_version,
        coinbasederivatives_marketdataapi_pref_version_vals,
        false);

    prefs_register_bool_preference(
        preferences,
        "show.headers",
        "Show Headers",
        "Show Headers in the protocol tree",
        &coinbasederivatives_marketdataapi_show_headers);

    prefs_register_bool_preference(
        preferences,
        "show.applicationmessages",
        "Show Application Messages",
        "Show Application Messages in the protocol tree",
        &coinbasederivatives_marketdataapi_show_application_messages);

    prefs_register_bool_preference(
        preferences,
        "show.structs",
        "Show Structs",
        "Show Structs in the protocol tree",
        &coinbasederivatives_marketdataapi_show_structs);

    prefs_register_bool_preference(
        preferences,
        "show.padding",
        "Show Padding",
        "Show padding bytes in the protocol tree",
        &coinbasederivatives_marketdataapi_show_padding);

    prefs_register_uint_preference(
        preferences,
        "decimal.places",
        "Decimal places",
        "Decimal places shown for scaled fields, the default is the full wire precision",
        10,
        &coinbasederivatives_marketdataapi_pref_decimal_places);

    prefs_register_bool_preference(
        preferences,
        "show.indexes",
        "Show Indexes",
        "Number the entries of a repeating group in the protocol tree",
        &coinbasederivatives_marketdataapi_pref_show_indexes);

    coinbasederivatives_marketdataapi_handle = register_dissector("coinbasederivatives.marketdataapi", dissect_coinbasederivatives_marketdataapi, proto_coinbasederivatives_marketdataapi);
}

void
proto_reg_handoff_coinbasederivatives_marketdataapi(void)
{
    heur_dissector_add("udp", dissect_coinbasederivatives_marketdataapi_heur, "CoinbaseDerivatives MarketDataApi over UDP",
        "coinbasederivatives_marketdataapi_udp", proto_coinbasederivatives_marketdataapi, HEURISTIC_ENABLE);

    dissector_add_for_decode_as("udp.port", coinbasederivatives_marketdataapi_handle);
}
