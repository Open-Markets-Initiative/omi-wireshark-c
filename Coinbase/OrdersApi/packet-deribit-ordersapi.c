/* packet-deribit-ordersapi.c
 * Deribit OrdersApi Wireshark Dissector
 *
 * Protocol:
 *   Organization: Coinbase
 *   Selection: automatic by send time, or forced by preference
 *   Versions:
 *     Version  Publication
 *     1.5      Friday, August 7, 2026
 *     1.4      Tuesday, August 4, 2026
 *     1.3      Tuesday, July 21, 2026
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

#include <epan/packet.h>
#include <epan/expert.h>
#include <epan/prefs.h>
#include <wsutil/array.h>
#include <wsutil/str_util.h>

void proto_register_deribit_ordersapi(void);
void proto_reg_handoff_deribit_ordersapi(void);

static dissector_handle_t deribit_ordersapi_handle;

static int proto_deribit_ordersapi;

/*
 * Deribit OrdersApi Header
 */

#define DERIBIT_ORDERSAPI_HEADER_SIZE 32 /* Sbe Message */

/*
 * Deribit OrdersApi Field Handles
 */

static int hf_deribit_ordersapi_ask_flags;
static int hf_deribit_ordersapi_ask_flags_v10;
static int hf_deribit_ordersapi_ask_order_id;
static int hf_deribit_ordersapi_ask_price;
static int hf_deribit_ordersapi_ask_price_optional;
static int hf_deribit_ordersapi_ask_reject_reason;
static int hf_deribit_ordersapi_ask_status;
static int hf_deribit_ordersapi_bid_flags;
static int hf_deribit_ordersapi_bid_flags_v10;
static int hf_deribit_ordersapi_bid_order_id;
static int hf_deribit_ordersapi_bid_price;
static int hf_deribit_ordersapi_bid_price_optional;
static int hf_deribit_ordersapi_bid_reject_reason;
static int hf_deribit_ordersapi_bid_status;
static int hf_deribit_ordersapi_block_length;
static int hf_deribit_ordersapi_cancel_on_disconnect;
static int hf_deribit_ordersapi_cancel_order_reject_reason;
static int hf_deribit_ordersapi_cancel_reason;
static int hf_deribit_ordersapi_client_id;
static int hf_deribit_ordersapi_client_order_id;
static int hf_deribit_ordersapi_correlation_id;
static int hf_deribit_ordersapi_correlation_id_optional;
static int hf_deribit_ordersapi_currency_pair_id;
static int hf_deribit_ordersapi_delta_level;
static int hf_deribit_ordersapi_details_data;
static int hf_deribit_ordersapi_details_length;
static int hf_deribit_ordersapi_exec_id;
static int hf_deribit_ordersapi_exponent;
static int hf_deribit_ordersapi_fill_id;
static int hf_deribit_ordersapi_fill_price;
static int hf_deribit_ordersapi_flags_cancel_flags;
static int hf_deribit_ordersapi_flags_fill_flags;
static int hf_deribit_ordersapi_flags_fill_flags_v14;
static int hf_deribit_ordersapi_flags_mass_quote_flags;
static int hf_deribit_ordersapi_flags_multi_part_event_flags;
static int hf_deribit_ordersapi_flags_order_flags;
static int hf_deribit_ordersapi_flags_order_flags_v15;
static int hf_deribit_ordersapi_flags_order_flags_v10;
static int hf_deribit_ordersapi_flags_replace_order_flags;
static int hf_deribit_ordersapi_from_sequence_number;
static int hf_deribit_ordersapi_frozen_until;
static int hf_deribit_ordersapi_frozen_until_time;
static int hf_deribit_ordersapi_heartbeat_interval_seconds;
static int hf_deribit_ordersapi_instrument_id;
static int hf_deribit_ordersapi_instrument_id_optional;
static int hf_deribit_ordersapi_is_fully_filled;
static int hf_deribit_ordersapi_is_last_message;
static int hf_deribit_ordersapi_is_liquidation;
static int hf_deribit_ordersapi_is_quote;
static int hf_deribit_ordersapi_is_resend;
static int hf_deribit_ordersapi_last_processed_seq_no;
static int hf_deribit_ordersapi_leg_side;
static int hf_deribit_ordersapi_liquidation_notifications;
static int hf_deribit_ordersapi_mantissa;
static int hf_deribit_ordersapi_mantissa_optional;
static int hf_deribit_ordersapi_market_limit;
static int hf_deribit_ordersapi_mass_cancel_reject_reason;
static int hf_deribit_ordersapi_mass_quote_reject_reason;
static int hf_deribit_ordersapi_match_id;
static int hf_deribit_ordersapi_message_length;
static int hf_deribit_ordersapi_mmp;
static int hf_deribit_ordersapi_mmp_group_id;
static int hf_deribit_ordersapi_mmp_status_reject_reason;
static int hf_deribit_ordersapi_new_sequence_number;
static int hf_deribit_ordersapi_num_in_group;
static int hf_deribit_ordersapi_order_id;
static int hf_deribit_ordersapi_order_id_optional;
static int hf_deribit_ordersapi_order_reject_reason;
static int hf_deribit_ordersapi_padding;
static int hf_deribit_ordersapi_padding_3;
static int hf_deribit_ordersapi_position_move_reason;
static int hf_deribit_ordersapi_post_only;
static int hf_deribit_ordersapi_post_only_reject;
static int hf_deribit_ordersapi_price;
static int hf_deribit_ordersapi_product_type;
static int hf_deribit_ordersapi_protocol_id;
static int hf_deribit_ordersapi_quantity_level;
static int hf_deribit_ordersapi_quote_id;
static int hf_deribit_ordersapi_reason_data;
static int hf_deribit_ordersapi_reason_length;
static int hf_deribit_ordersapi_receive_time;
static int hf_deribit_ordersapi_ref_sequence_number;
static int hf_deribit_ordersapi_reject_reason;
static int hf_deribit_ordersapi_reserved_2_to_8;
static int hf_deribit_ordersapi_reserved_3_to_8;
static int hf_deribit_ordersapi_reserved_4_to_16;
static int hf_deribit_ordersapi_reserved_4_to_8;
static int hf_deribit_ordersapi_reserved_7_to_16;
static int hf_deribit_ordersapi_reserved_bits;
static int hf_deribit_ordersapi_reset_mmp;
static int hf_deribit_ordersapi_reset_seq_num;
static int hf_deribit_ordersapi_role;
static int hf_deribit_ordersapi_schema_version;
static int hf_deribit_ordersapi_secret;
static int hf_deribit_ordersapi_self_match_prevention_id;
static int hf_deribit_ordersapi_self_trading_mode;
static int hf_deribit_ordersapi_send_time_ns;
static int hf_deribit_ordersapi_sequence_number;
static int hf_deribit_ordersapi_session_cancel_on_disconnect;
static int hf_deribit_ordersapi_session_flags;
static int hf_deribit_ordersapi_side;
static int hf_deribit_ordersapi_status;
static int hf_deribit_ordersapi_template_id;
static int hf_deribit_ordersapi_time_in_force;
static int hf_deribit_ordersapi_timestamp;
static int hf_deribit_ordersapi_to_sequence_number;
static int hf_deribit_ordersapi_total_order_count;
static int hf_deribit_ordersapi_trigger;
static int hf_deribit_ordersapi_unused_bit_1;
static int hf_deribit_ordersapi_vega_level;

/*
 * Deribit OrdersApi Subtrees
 */

static int ett_deribit_ordersapi;
static int ett_deribit_ordersapi_header;
static int ett_deribit_ordersapi_message;
static int ett_deribit_ordersapi_session_flags;
static int ett_deribit_ordersapi_flags_order_flags;
static int ett_deribit_ordersapi_flags_replace_order_flags;
static int ett_deribit_ordersapi_flags_mass_quote_flags;
static int ett_deribit_ordersapi_bid_flags;
static int ett_deribit_ordersapi_ask_flags;
static int ett_deribit_ordersapi_flags_order_flags_v15;
static int ett_deribit_ordersapi_flags_fill_flags;
static int ett_deribit_ordersapi_flags_multi_part_event_flags;
static int ett_deribit_ordersapi_flags_cancel_flags;
static int ett_deribit_ordersapi_flags_fill_flags_v14;
static int ett_deribit_ordersapi_flags_order_flags_v10;
static int ett_deribit_ordersapi_bid_flags_v10;
static int ett_deribit_ordersapi_ask_flags_v10;
static int ett_deribit_ordersapi_message_header;
static int ett_deribit_ordersapi_reason;
static int ett_deribit_ordersapi_details;
static int ett_deribit_ordersapi_quantity;
static int ett_deribit_ordersapi_show_qty;
static int ett_deribit_ordersapi_mass_quote_request_message_quotes_groups;
static int ett_deribit_ordersapi_group_size_encoding;
static int ett_deribit_ordersapi_mass_quote_request_message_quotes_group;
static int ett_deribit_ordersapi_bid_qty;
static int ett_deribit_ordersapi_ask_qty;
static int ett_deribit_ordersapi_total_filled;
static int ett_deribit_ordersapi_visible_qty;
static int ett_deribit_ordersapi_new_order_response_message_fills_groups;
static int ett_deribit_ordersapi_new_order_response_message_fills_group;
static int ett_deribit_ordersapi_fill_qty;
static int ett_deribit_ordersapi_new_order_response_message_legs_groups;
static int ett_deribit_ordersapi_new_order_response_message_legs_group;
static int ett_deribit_ordersapi_amend_order_response_message_fills_groups;
static int ett_deribit_ordersapi_amend_order_response_message_fills_group;
static int ett_deribit_ordersapi_amend_order_response_message_legs_groups;
static int ett_deribit_ordersapi_amend_order_response_message_legs_group;
static int ett_deribit_ordersapi_quantity_v15;
static int ett_deribit_ordersapi_total_filled_v15;
static int ett_deribit_ordersapi_mass_quote_response_message_quotes_groups;
static int ett_deribit_ordersapi_mass_quote_response_message_quotes_group;
static int ett_deribit_ordersapi_bid_filled_qty;
static int ett_deribit_ordersapi_ask_filled_qty;
static int ett_deribit_ordersapi_mass_quote_response_message_bid_fills_groups;
static int ett_deribit_ordersapi_mass_quote_response_message_bid_fills_group;
static int ett_deribit_ordersapi_mass_quote_response_message_ask_fills_groups;
static int ett_deribit_ordersapi_mass_quote_response_message_ask_fills_group;
static int ett_deribit_ordersapi_mass_quote_response_message_legs_groups;
static int ett_deribit_ordersapi_mass_quote_response_message_legs_group;
static int ett_deribit_ordersapi_order_filled_message_fills_groups;
static int ett_deribit_ordersapi_order_filled_message_fills_group;
static int ett_deribit_ordersapi_order_filled_message_legs_groups;
static int ett_deribit_ordersapi_order_filled_message_legs_group;
static int ett_deribit_ordersapi_orders_canceled_message_orders_groups;
static int ett_deribit_ordersapi_orders_canceled_message_orders_group;
static int ett_deribit_ordersapi_order_placed_message_fills_groups;
static int ett_deribit_ordersapi_order_placed_message_fills_group;
static int ett_deribit_ordersapi_order_placed_message_legs_groups;
static int ett_deribit_ordersapi_order_placed_message_legs_group;
static int ett_deribit_ordersapi_mass_quote_orders_placed_message_orders_groups;
static int ett_deribit_ordersapi_mass_quote_orders_placed_message_orders_group;
static int ett_deribit_ordersapi_mass_quote_orders_placed_message_fills_groups;
static int ett_deribit_ordersapi_mass_quote_orders_placed_message_fills_group;
static int ett_deribit_ordersapi_mass_quote_orders_placed_message_legs_groups;
static int ett_deribit_ordersapi_mass_quote_orders_placed_message_legs_group;
static int ett_deribit_ordersapi_order_filled_message_fills_groups_v14;
static int ett_deribit_ordersapi_order_filled_message_fills_group_v14;
static int ett_deribit_ordersapi_mass_quote_request_message_quotes_groups_v10;
static int ett_deribit_ordersapi_mass_quote_request_message_quotes_group_v10;

/*
 * Deribit OrdersApi Expert Information
 */

static expert_field ei_deribit_ordersapi_length;

/*
 * Deribit OrdersApi Preferences
 */


#define DERIBIT_ORDERSAPI_VERSION_AUTOMATIC 0
#define DERIBIT_ORDERSAPI_VERSION_1_5     1
#define DERIBIT_ORDERSAPI_VERSION_1_4     2
#define DERIBIT_ORDERSAPI_VERSION_1_3     3
#define DERIBIT_ORDERSAPI_VERSION_1_0     4
#define DERIBIT_ORDERSAPI_VERSION_0_1     5

static const enum_val_t deribit_ordersapi_pref_version_vals[] = {
    { "automatic", "Automatic (by send time)", DERIBIT_ORDERSAPI_VERSION_AUTOMATIC },
    { "v1.5", "1.5", DERIBIT_ORDERSAPI_VERSION_1_5 },
    { "v1.4", "1.4", DERIBIT_ORDERSAPI_VERSION_1_4 },
    { "v1.3", "1.3", DERIBIT_ORDERSAPI_VERSION_1_3 },
    { "v1.0", "1.0", DERIBIT_ORDERSAPI_VERSION_1_0 },
    { "v0.1", "0.1", DERIBIT_ORDERSAPI_VERSION_0_1 },
    { NULL, NULL, 0 }
};

/* The version a frame was read with, for the protocol line */
static const char *
deribit_ordersapi_version_name(int version)
{
    switch (version) {
    case DERIBIT_ORDERSAPI_VERSION_1_5:
        return "1.5";
    case DERIBIT_ORDERSAPI_VERSION_1_4:
        return "1.4";
    case DERIBIT_ORDERSAPI_VERSION_1_3:
        return "1.3";
    case DERIBIT_ORDERSAPI_VERSION_1_0:
        return "1.0";
    case DERIBIT_ORDERSAPI_VERSION_0_1:
        return "0.1";
    }

    return "";
}

static int deribit_ordersapi_pref_version = DERIBIT_ORDERSAPI_VERSION_AUTOMATIC;

/* Version effective times, seconds since the unix epoch */
#define DERIBIT_ORDERSAPI_EFFECTIVE_1_5 UINT64_C(1786060800) /* 2026-08-07 */
#define DERIBIT_ORDERSAPI_EFFECTIVE_1_4 UINT64_C(1785801600) /* 2026-08-04 */
#define DERIBIT_ORDERSAPI_EFFECTIVE_1_3 UINT64_C(1784592000) /* 2026-07-21 */
#define DERIBIT_ORDERSAPI_EFFECTIVE_1_0 UINT64_C(1778025600) /* 2026-05-06 */

/* Show preferences, one per message and struct */
static bool deribit_ordersapi_show_headers = true;
static bool deribit_ordersapi_show_application_messages = true;
static bool deribit_ordersapi_show_structs = true;

/* Show padding preference */

static bool deribit_ordersapi_show_padding = false;

/* Decimal places shown, the wire precision by default */

static unsigned deribit_ordersapi_pref_decimal_places = 9;

/* Entries of a repeating group are numbered */

static bool deribit_ordersapi_pref_show_indexes = true;

/* Ports the feed arrives on, assigned per deployment */
#define DERIBIT_ORDERSAPI_PORTS_PREFERENCE_DEFAULT "4210,4211,4212,4213,4214"
#define DERIBIT_ORDERSAPI_PORTS_PREFERENCE_MAXIMUM 65535

static range_t *deribit_ordersapi_pref_ports;

/*
 * Deribit OrdersApi Methods
 */

/* Select the protocol version, from the preference or the capture
   clock in seconds since the unix epoch, among the versions that
   can have written the schema the frame declares */
static int
deribit_ordersapi_version(uint64_t seconds)
{
    if (deribit_ordersapi_pref_version != DERIBIT_ORDERSAPI_VERSION_AUTOMATIC) {
        return deribit_ordersapi_pref_version;
    }

    if (seconds >= DERIBIT_ORDERSAPI_EFFECTIVE_1_5) {
        return DERIBIT_ORDERSAPI_VERSION_1_5;
    }

    if (seconds >= DERIBIT_ORDERSAPI_EFFECTIVE_1_4) {
        return DERIBIT_ORDERSAPI_VERSION_1_4;
    }

    if (seconds >= DERIBIT_ORDERSAPI_EFFECTIVE_1_3) {
        return DERIBIT_ORDERSAPI_VERSION_1_3;
    }

    if (seconds >= DERIBIT_ORDERSAPI_EFFECTIVE_1_0) {
        return DERIBIT_ORDERSAPI_VERSION_1_0;
    }

    return DERIBIT_ORDERSAPI_VERSION_0_1;
}

/* Round the fraction to the preferred decimal places, half away from zero */
static void
deribit_ordersapi_decimal_places(char *buf)
{
    char *point = strchr(buf, '.');

    if (point == NULL) {
        return;
    }

    unsigned places = deribit_ordersapi_pref_decimal_places;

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
deribit_ordersapi_format_decimal_9_64(char *buf, uint64_t raw)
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

    deribit_ordersapi_decimal_places(buf);
}

/* Format an implied 9 decimal place value */
static void
deribit_ordersapi_format_decimal_9_64_nullable(char *buf, uint64_t raw)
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

    deribit_ordersapi_decimal_places(buf);
}

/* Format a nullable integer, the label alone for the sentinel */
static void
deribit_ordersapi_format_nullable_int64_minus9223372036854775808(char *buf, uint64_t raw)
{
    int64_t value = (int64_t)raw;

    if (value == INT64_MIN) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%" PRId64, value);
}

/* Format a mantissa scaled by a power of ten, written from its own digits */
static void
deribit_ordersapi_format_exponent(char *buf, int64_t mantissa, int exponent)
{
    char digits[24];
    uint64_t magnitude = (uint64_t)mantissa;
    const char *sign = "";

    if (mantissa < 0) {
        magnitude = (uint64_t)0 - magnitude;
        sign = "-";
    }

    snprintf(digits, sizeof digits, "%" PRIu64, magnitude);

    size_t length = strlen(digits);
    int written = snprintf(buf, ITEM_LABEL_LENGTH, "%s", sign);

    if (exponent >= 0) {
        written += snprintf(buf + written, ITEM_LABEL_LENGTH - written, "%s", digits);

        for (int zero = 0; zero < exponent && written < ITEM_LABEL_LENGTH - 1; zero++) {
            buf[written++] = '0';
        }

        buf[written] = '\0';
        return;
    }

    size_t places = (size_t)(-exponent);

    if (length > places) {
        snprintf(buf + written, ITEM_LABEL_LENGTH - written, "%.*s.%s", (int)(length - places), digits, digits + length - places);
    }
    else {
        written += snprintf(buf + written, ITEM_LABEL_LENGTH - written, "0.");

        for (size_t zero = length; zero < places && written < ITEM_LABEL_LENGTH - 1; zero++) {
            buf[written++] = '0';
        }

        snprintf(buf + written, ITEM_LABEL_LENGTH - written, "%s", digits);
    }

    deribit_ordersapi_decimal_places(buf);
}

/*
 * Deribit OrdersApi Fields
 */

/* Ask Order Id */
#define DERIBIT_ORDERSAPI_ASK_ORDER_ID_SIZE 8

static unsigned
parse_deribit_ordersapi_ask_order_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_ask_order_id, tvb, offset, DERIBIT_ORDERSAPI_ASK_ORDER_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_ASK_ORDER_ID_SIZE;
}

/* Ask Price */
#define DERIBIT_ORDERSAPI_ASK_PRICE_SIZE 8

static unsigned
parse_deribit_ordersapi_ask_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_ask_price, tvb, offset, DERIBIT_ORDERSAPI_ASK_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_ASK_PRICE_SIZE;
}

/* Ask Price Optional */
#define DERIBIT_ORDERSAPI_ASK_PRICE_OPTIONAL_SIZE 8

static unsigned
parse_deribit_ordersapi_ask_price_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_ask_price_optional, tvb, offset, DERIBIT_ORDERSAPI_ASK_PRICE_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_ASK_PRICE_OPTIONAL_SIZE;
}

/* Ask Reject Reason */
#define DERIBIT_ORDERSAPI_ASK_REJECT_REASON_SIZE 1

static const value_string deribit_ordersapi_ask_reject_reason_vals[] = {
    { 0, "System Error" },
    { 1, "Invalid Instrument" },
    { 2, "Invalid Field" },
    { 3, "Insufficient Margin" },
    { 4, "Duplicate Client Order Id" },
    { 5, "Invalid Quantity" },
    { 6, "Invalid Price" },
    { 7, "Not Allowed By Market State" },
    { 8, "Post Only" },
    { 9, "Too Many Open Orders" },
    { 10, "Permission Error" },
    { 11, "Portfolio Not Found" },
    { 12, "Order Not Found" },
    { 13, "Mmp Not Configured" },
    { 14, "Mmp Max Quote Qty Exceeded" },
    { 15, "Mmp Group Frozen" },
    { 16, "Invalid Margin Mode" },
    { 17, "In Liquidation" },
    { 18, "Risk Check Timed Out" },
    { 19, "Too Many Pending Replaces" },
    { 20, "Iceberg Not Allowed" },
    { 21, "Invalid Allocations" },
    { 22, "Price Too High" },
    { 23, "Price Too Low" },
    { 24, "Price Band Unavailable" },
    { 25, "Rate Limit" },
    { 26, "Portfolio Locked" },
    { 27, "Position Limit Exceeded" },
    { 28, "Order Size Limit Exceeded" },
    { 29, "Member Speed Bump Limit Exceeded" },
    { 30, "Mmp Min Freeze Time Not Elapsed" },
    { 31, "Cancel Only" },
    { 32, "Portfolio Instrument Not Allowed" },
    { 33, "Mmp Required" },
    { 0, NULL }
};

static unsigned
parse_deribit_ordersapi_ask_reject_reason(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_ask_reject_reason, tvb, offset, DERIBIT_ORDERSAPI_ASK_REJECT_REASON_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_ASK_REJECT_REASON_SIZE;
}

/* Ask Status */
#define DERIBIT_ORDERSAPI_ASK_STATUS_SIZE 1

static const value_string deribit_ordersapi_ask_status_vals[] = {
    { 0, "Inactive" },
    { 1, "Unmodified" },
    { 2, "Qty Reduced" },
    { 3, "Updated" },
    { 4, "Filled" },
    { 5, "Canceled By Request" },
    { 6, "Canceled By Mmp" },
    { 7, "Canceled By Self Match" },
    { 8, "Speed Bumped" },
    { 0, NULL }
};

static unsigned
parse_deribit_ordersapi_ask_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_ask_status, tvb, offset, DERIBIT_ORDERSAPI_ASK_STATUS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_ASK_STATUS_SIZE;
}

/* Bid Order Id */
#define DERIBIT_ORDERSAPI_BID_ORDER_ID_SIZE 8

static unsigned
parse_deribit_ordersapi_bid_order_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_bid_order_id, tvb, offset, DERIBIT_ORDERSAPI_BID_ORDER_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_BID_ORDER_ID_SIZE;
}

/* Bid Price */
#define DERIBIT_ORDERSAPI_BID_PRICE_SIZE 8

static unsigned
parse_deribit_ordersapi_bid_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_bid_price, tvb, offset, DERIBIT_ORDERSAPI_BID_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_BID_PRICE_SIZE;
}

/* Bid Price Optional */
#define DERIBIT_ORDERSAPI_BID_PRICE_OPTIONAL_SIZE 8

static unsigned
parse_deribit_ordersapi_bid_price_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_bid_price_optional, tvb, offset, DERIBIT_ORDERSAPI_BID_PRICE_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_BID_PRICE_OPTIONAL_SIZE;
}

/* Bid Reject Reason */
#define DERIBIT_ORDERSAPI_BID_REJECT_REASON_SIZE 1

static const value_string deribit_ordersapi_bid_reject_reason_vals[] = {
    { 0, "System Error" },
    { 1, "Invalid Instrument" },
    { 2, "Invalid Field" },
    { 3, "Insufficient Margin" },
    { 4, "Duplicate Client Order Id" },
    { 5, "Invalid Quantity" },
    { 6, "Invalid Price" },
    { 7, "Not Allowed By Market State" },
    { 8, "Post Only" },
    { 9, "Too Many Open Orders" },
    { 10, "Permission Error" },
    { 11, "Portfolio Not Found" },
    { 12, "Order Not Found" },
    { 13, "Mmp Not Configured" },
    { 14, "Mmp Max Quote Qty Exceeded" },
    { 15, "Mmp Group Frozen" },
    { 16, "Invalid Margin Mode" },
    { 17, "In Liquidation" },
    { 18, "Risk Check Timed Out" },
    { 19, "Too Many Pending Replaces" },
    { 20, "Iceberg Not Allowed" },
    { 21, "Invalid Allocations" },
    { 22, "Price Too High" },
    { 23, "Price Too Low" },
    { 24, "Price Band Unavailable" },
    { 25, "Rate Limit" },
    { 26, "Portfolio Locked" },
    { 27, "Position Limit Exceeded" },
    { 28, "Order Size Limit Exceeded" },
    { 29, "Member Speed Bump Limit Exceeded" },
    { 30, "Mmp Min Freeze Time Not Elapsed" },
    { 31, "Cancel Only" },
    { 32, "Portfolio Instrument Not Allowed" },
    { 33, "Mmp Required" },
    { 0, NULL }
};

static unsigned
parse_deribit_ordersapi_bid_reject_reason(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_bid_reject_reason, tvb, offset, DERIBIT_ORDERSAPI_BID_REJECT_REASON_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_BID_REJECT_REASON_SIZE;
}

/* Bid Status */
#define DERIBIT_ORDERSAPI_BID_STATUS_SIZE 1

static const value_string deribit_ordersapi_bid_status_vals[] = {
    { 0, "Inactive" },
    { 1, "Unmodified" },
    { 2, "Qty Reduced" },
    { 3, "Updated" },
    { 4, "Filled" },
    { 5, "Canceled By Request" },
    { 6, "Canceled By Mmp" },
    { 7, "Canceled By Self Match" },
    { 8, "Speed Bumped" },
    { 0, NULL }
};

static unsigned
parse_deribit_ordersapi_bid_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_bid_status, tvb, offset, DERIBIT_ORDERSAPI_BID_STATUS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_BID_STATUS_SIZE;
}

/* Block Length */
#define DERIBIT_ORDERSAPI_BLOCK_LENGTH_SIZE 2

static unsigned
parse_deribit_ordersapi_block_length(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_block_length, tvb, offset, DERIBIT_ORDERSAPI_BLOCK_LENGTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_BLOCK_LENGTH_SIZE;
}

/* Cancel Order Reject Reason */
#define DERIBIT_ORDERSAPI_CANCEL_ORDER_REJECT_REASON_SIZE 1

static const value_string deribit_ordersapi_cancel_order_reject_reason_vals[] = {
    { 0, "Error" },
    { 1, "Unknown Order" },
    { 2, "Client Permission Error" },
    { 3, "Not Allowed By Market State" },
    { 4, "Cancel Pending" },
    { 5, "In Liquidation" },
    { 6, "Invalid Instrument" },
    { 7, "Time In Force" },
    { 8, "Speed Bump Converted To Ioc" },
    { 0, NULL }
};

static unsigned
parse_deribit_ordersapi_cancel_order_reject_reason(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_cancel_order_reject_reason, tvb, offset, DERIBIT_ORDERSAPI_CANCEL_ORDER_REJECT_REASON_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_CANCEL_ORDER_REJECT_REASON_SIZE;
}

/* Cancel Reason */
#define DERIBIT_ORDERSAPI_CANCEL_REASON_SIZE 1

static const value_string deribit_ordersapi_cancel_reason_vals[] = {
    { 0, "Unknown" },
    { 1, "Self Match Prevention" },
    { 2, "Time In Force" },
    { 3, "Admin" },
    { 4, "Mm Protection" },
    { 5, "Liquidation" },
    { 6, "Market State Transition" },
    { 7, "Client Disconnect" },
    { 8, "Reduce Only" },
    { 9, "Delivered" },
    { 10, "Settlement" },
    { 11, "Book Deactivated" },
    { 12, "By Request" },
    { 13, "Risk Check Timed Out" },
    { 14, "Mmp Group Deleted" },
    { 15, "Portfolio Locked" },
    { 16, "Post Only" },
    { 17, "Qty Tick Size Rescale" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
deribit_ordersapi_format_cancel_reason(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == INT8_MIN) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, deribit_ordersapi_cancel_reason_vals, "Unknown"), value);
}

static unsigned
parse_deribit_ordersapi_cancel_reason(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_cancel_reason, tvb, offset, DERIBIT_ORDERSAPI_CANCEL_REASON_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_CANCEL_REASON_SIZE;
}

/* Client Id */
#define DERIBIT_ORDERSAPI_CLIENT_ID_SIZE 16

static unsigned
parse_deribit_ordersapi_client_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_client_id, tvb, offset, DERIBIT_ORDERSAPI_CLIENT_ID_SIZE, ENC_ASCII);

    return offset + DERIBIT_ORDERSAPI_CLIENT_ID_SIZE;
}

/* Client Order Id */
#define DERIBIT_ORDERSAPI_CLIENT_ORDER_ID_SIZE 8

static unsigned
parse_deribit_ordersapi_client_order_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_client_order_id, tvb, offset, DERIBIT_ORDERSAPI_CLIENT_ORDER_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_CLIENT_ORDER_ID_SIZE;
}

/* Correlation Id */
#define DERIBIT_ORDERSAPI_CORRELATION_ID_SIZE 8

static unsigned
parse_deribit_ordersapi_correlation_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_correlation_id, tvb, offset, DERIBIT_ORDERSAPI_CORRELATION_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_CORRELATION_ID_SIZE;
}

/* Correlation Id Optional */
#define DERIBIT_ORDERSAPI_CORRELATION_ID_OPTIONAL_SIZE 8

static unsigned
parse_deribit_ordersapi_correlation_id_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_correlation_id_optional, tvb, offset, DERIBIT_ORDERSAPI_CORRELATION_ID_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_CORRELATION_ID_OPTIONAL_SIZE;
}

/* Currency Pair Id */
#define DERIBIT_ORDERSAPI_CURRENCY_PAIR_ID_SIZE 8

static unsigned
parse_deribit_ordersapi_currency_pair_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_currency_pair_id, tvb, offset, DERIBIT_ORDERSAPI_CURRENCY_PAIR_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_CURRENCY_PAIR_ID_SIZE;
}

/* Delta Level */
#define DERIBIT_ORDERSAPI_DELTA_LEVEL_SIZE 8

static unsigned
parse_deribit_ordersapi_delta_level(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_delta_level, tvb, offset, DERIBIT_ORDERSAPI_DELTA_LEVEL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_DELTA_LEVEL_SIZE;
}

static unsigned
parse_deribit_ordersapi_details_data(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset, unsigned size)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_details_data, tvb, offset, size, ENC_ASCII);

    return offset + size;
}

/* Details Length */
#define DERIBIT_ORDERSAPI_DETAILS_LENGTH_SIZE 1

static unsigned
parse_deribit_ordersapi_details_length(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_details_length, tvb, offset, DERIBIT_ORDERSAPI_DETAILS_LENGTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_DETAILS_LENGTH_SIZE;
}

/* Exec Id */
#define DERIBIT_ORDERSAPI_EXEC_ID_SIZE 8

static unsigned
parse_deribit_ordersapi_exec_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_exec_id, tvb, offset, DERIBIT_ORDERSAPI_EXEC_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_EXEC_ID_SIZE;
}

/* Exponent */
#define DERIBIT_ORDERSAPI_EXPONENT_SIZE 1

static unsigned
parse_deribit_ordersapi_exponent(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_exponent, tvb, offset, DERIBIT_ORDERSAPI_EXPONENT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_EXPONENT_SIZE;
}

/* Fill Id */
#define DERIBIT_ORDERSAPI_FILL_ID_SIZE 8

static unsigned
parse_deribit_ordersapi_fill_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_fill_id, tvb, offset, DERIBIT_ORDERSAPI_FILL_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_FILL_ID_SIZE;
}

/* Fill Price */
#define DERIBIT_ORDERSAPI_FILL_PRICE_SIZE 8

static unsigned
parse_deribit_ordersapi_fill_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_fill_price, tvb, offset, DERIBIT_ORDERSAPI_FILL_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_FILL_PRICE_SIZE;
}

/* From Sequence Number */
#define DERIBIT_ORDERSAPI_FROM_SEQUENCE_NUMBER_SIZE 8

static unsigned
parse_deribit_ordersapi_from_sequence_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_from_sequence_number, tvb, offset, DERIBIT_ORDERSAPI_FROM_SEQUENCE_NUMBER_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_FROM_SEQUENCE_NUMBER_SIZE;
}

/* Frozen Until */
#define DERIBIT_ORDERSAPI_FROZEN_UNTIL_SIZE 8

static unsigned
parse_deribit_ordersapi_frozen_until(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_frozen_until, tvb, offset, DERIBIT_ORDERSAPI_FROZEN_UNTIL_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_FROZEN_UNTIL_SIZE;
}

/* Frozen Until Time */
#define DERIBIT_ORDERSAPI_FROZEN_UNTIL_TIME_SIZE 8

static unsigned
parse_deribit_ordersapi_frozen_until_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    if (tvb_get_letoh64(tvb, offset) == 0x8000000000000000) {
        nstime_t empty = NSTIME_INIT_ZERO;

        proto_tree_add_time_format_value(tree, hf_deribit_ordersapi_frozen_until_time, tvb, offset, DERIBIT_ORDERSAPI_FROZEN_UNTIL_TIME_SIZE, &empty, "%s", "No Value");
    }
    else {
        proto_tree_add_item(tree, hf_deribit_ordersapi_frozen_until_time, tvb, offset, DERIBIT_ORDERSAPI_FROZEN_UNTIL_TIME_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);
    }

    return offset + DERIBIT_ORDERSAPI_FROZEN_UNTIL_TIME_SIZE;
}

/* Heartbeat Interval Seconds */
#define DERIBIT_ORDERSAPI_HEARTBEAT_INTERVAL_SECONDS_SIZE 4

static unsigned
parse_deribit_ordersapi_heartbeat_interval_seconds(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_heartbeat_interval_seconds, tvb, offset, DERIBIT_ORDERSAPI_HEARTBEAT_INTERVAL_SECONDS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_HEARTBEAT_INTERVAL_SECONDS_SIZE;
}

/* Instrument Id */
#define DERIBIT_ORDERSAPI_INSTRUMENT_ID_SIZE 8

static unsigned
parse_deribit_ordersapi_instrument_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_instrument_id, tvb, offset, DERIBIT_ORDERSAPI_INSTRUMENT_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_INSTRUMENT_ID_SIZE;
}

/* Instrument Id Optional */
#define DERIBIT_ORDERSAPI_INSTRUMENT_ID_OPTIONAL_SIZE 8

static unsigned
parse_deribit_ordersapi_instrument_id_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_instrument_id_optional, tvb, offset, DERIBIT_ORDERSAPI_INSTRUMENT_ID_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_INSTRUMENT_ID_OPTIONAL_SIZE;
}

/* Last Processed Seq No */
#define DERIBIT_ORDERSAPI_LAST_PROCESSED_SEQ_NO_SIZE 8

static unsigned
parse_deribit_ordersapi_last_processed_seq_no(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_last_processed_seq_no, tvb, offset, DERIBIT_ORDERSAPI_LAST_PROCESSED_SEQ_NO_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_LAST_PROCESSED_SEQ_NO_SIZE;
}

/* Leg Side */
#define DERIBIT_ORDERSAPI_LEG_SIDE_SIZE 1

static const value_string deribit_ordersapi_leg_side_vals[] = {
    { 1, "Buy" },
    { 0, "Both" },
    { -1, "Sell" },
    { 0, NULL }
};

static unsigned
parse_deribit_ordersapi_leg_side(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_leg_side, tvb, offset, DERIBIT_ORDERSAPI_LEG_SIDE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_LEG_SIDE_SIZE;
}

/* Liquidation Notifications */
#define DERIBIT_ORDERSAPI_LIQUIDATION_NOTIFICATIONS_SIZE 1

static const value_string deribit_ordersapi_liquidation_notifications_vals[] = {
    { 0, "False" },
    { 1, "True" },
    { 0, NULL }
};

static unsigned
parse_deribit_ordersapi_liquidation_notifications(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_liquidation_notifications, tvb, offset, DERIBIT_ORDERSAPI_LIQUIDATION_NOTIFICATIONS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_LIQUIDATION_NOTIFICATIONS_SIZE;
}

/* Mantissa */
#define DERIBIT_ORDERSAPI_MANTISSA_SIZE 8

static unsigned
parse_deribit_ordersapi_mantissa(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_mantissa, tvb, offset, DERIBIT_ORDERSAPI_MANTISSA_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_MANTISSA_SIZE;
}

/* Mantissa Optional */
#define DERIBIT_ORDERSAPI_MANTISSA_OPTIONAL_SIZE 8

static unsigned
parse_deribit_ordersapi_mantissa_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_mantissa_optional, tvb, offset, DERIBIT_ORDERSAPI_MANTISSA_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_MANTISSA_OPTIONAL_SIZE;
}

/* Mass Cancel Reject Reason */
#define DERIBIT_ORDERSAPI_MASS_CANCEL_REJECT_REASON_SIZE 1

static const value_string deribit_ordersapi_mass_cancel_reject_reason_vals[] = {
    { 0, "Error" },
    { 1, "Invalid Mmp Group" },
    { 2, "Client Permission Error" },
    { 3, "Not Allowed By Market State" },
    { 0, NULL }
};

static unsigned
parse_deribit_ordersapi_mass_cancel_reject_reason(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_mass_cancel_reject_reason, tvb, offset, DERIBIT_ORDERSAPI_MASS_CANCEL_REJECT_REASON_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_MASS_CANCEL_REJECT_REASON_SIZE;
}

/* Mass Quote Reject Reason */
#define DERIBIT_ORDERSAPI_MASS_QUOTE_REJECT_REASON_SIZE 1

static const value_string deribit_ordersapi_mass_quote_reject_reason_vals[] = {
    { 0, "System Error" },
    { 1, "Invalid Mmp Group" },
    { 2, "Mmp Group Disabled" },
    { 3, "Mmp Group Frozen" },
    { 4, "Too Many Quotes" },
    { 5, "Invalid Instrument" },
    { 6, "Rate Limit" },
    { 7, "Portfolio Locked" },
    { 8, "Duplicate Instrument" },
    { 9, "Mmp Min Freeze Time Not Elapsed" },
    { 10, "Portfolio Instrument Not Allowed" },
    { 0, NULL }
};

static unsigned
parse_deribit_ordersapi_mass_quote_reject_reason(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_mass_quote_reject_reason, tvb, offset, DERIBIT_ORDERSAPI_MASS_QUOTE_REJECT_REASON_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_MASS_QUOTE_REJECT_REASON_SIZE;
}

/* Match Id */
#define DERIBIT_ORDERSAPI_MATCH_ID_SIZE 8

static unsigned
parse_deribit_ordersapi_match_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_match_id, tvb, offset, DERIBIT_ORDERSAPI_MATCH_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_MATCH_ID_SIZE;
}

/* Message Length */
#define DERIBIT_ORDERSAPI_MESSAGE_LENGTH_SIZE 2

static unsigned
parse_deribit_ordersapi_message_length(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_message_length, tvb, offset, DERIBIT_ORDERSAPI_MESSAGE_LENGTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_MESSAGE_LENGTH_SIZE;
}

/* Mmp Group Id */
#define DERIBIT_ORDERSAPI_MMP_GROUP_ID_SIZE 8

static unsigned
parse_deribit_ordersapi_mmp_group_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_mmp_group_id, tvb, offset, DERIBIT_ORDERSAPI_MMP_GROUP_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_MMP_GROUP_ID_SIZE;
}

/* Mmp Status Reject Reason */
#define DERIBIT_ORDERSAPI_MMP_STATUS_REJECT_REASON_SIZE 1

static const value_string deribit_ordersapi_mmp_status_reject_reason_vals[] = {
    { 0, "System Error" },
    { 1, "Invalid Mmp Group" },
    { 0, NULL }
};

static unsigned
parse_deribit_ordersapi_mmp_status_reject_reason(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_mmp_status_reject_reason, tvb, offset, DERIBIT_ORDERSAPI_MMP_STATUS_REJECT_REASON_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_MMP_STATUS_REJECT_REASON_SIZE;
}

/* New Sequence Number */
#define DERIBIT_ORDERSAPI_NEW_SEQUENCE_NUMBER_SIZE 8

static unsigned
parse_deribit_ordersapi_new_sequence_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_new_sequence_number, tvb, offset, DERIBIT_ORDERSAPI_NEW_SEQUENCE_NUMBER_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_NEW_SEQUENCE_NUMBER_SIZE;
}

/* Num In Group */
#define DERIBIT_ORDERSAPI_NUM_IN_GROUP_SIZE 2

static unsigned
parse_deribit_ordersapi_num_in_group(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_num_in_group, tvb, offset, DERIBIT_ORDERSAPI_NUM_IN_GROUP_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_NUM_IN_GROUP_SIZE;
}

/* Order Id */
#define DERIBIT_ORDERSAPI_ORDER_ID_SIZE 8

static unsigned
parse_deribit_ordersapi_order_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_order_id, tvb, offset, DERIBIT_ORDERSAPI_ORDER_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_ORDER_ID_SIZE;
}

/* Order Id Optional */
#define DERIBIT_ORDERSAPI_ORDER_ID_OPTIONAL_SIZE 8

static unsigned
parse_deribit_ordersapi_order_id_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_order_id_optional, tvb, offset, DERIBIT_ORDERSAPI_ORDER_ID_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_ORDER_ID_OPTIONAL_SIZE;
}

/* Order Reject Reason */
#define DERIBIT_ORDERSAPI_ORDER_REJECT_REASON_SIZE 1

static const value_string deribit_ordersapi_order_reject_reason_vals[] = {
    { 0, "System Error" },
    { 1, "Invalid Instrument" },
    { 2, "Invalid Field" },
    { 3, "Insufficient Margin" },
    { 4, "Duplicate Client Order Id" },
    { 5, "Invalid Quantity" },
    { 6, "Invalid Price" },
    { 7, "Not Allowed By Market State" },
    { 8, "Post Only" },
    { 9, "Too Many Open Orders" },
    { 10, "Permission Error" },
    { 11, "Portfolio Not Found" },
    { 12, "Order Not Found" },
    { 13, "Mmp Not Configured" },
    { 14, "Mmp Max Quote Qty Exceeded" },
    { 15, "Mmp Group Frozen" },
    { 16, "Invalid Margin Mode" },
    { 17, "In Liquidation" },
    { 18, "Risk Check Timed Out" },
    { 19, "Too Many Pending Replaces" },
    { 20, "Iceberg Not Allowed" },
    { 21, "Invalid Allocations" },
    { 22, "Price Too High" },
    { 23, "Price Too Low" },
    { 24, "Price Band Unavailable" },
    { 25, "Rate Limit" },
    { 26, "Portfolio Locked" },
    { 27, "Position Limit Exceeded" },
    { 28, "Order Size Limit Exceeded" },
    { 29, "Member Speed Bump Limit Exceeded" },
    { 30, "Mmp Min Freeze Time Not Elapsed" },
    { 31, "Cancel Only" },
    { 32, "Portfolio Instrument Not Allowed" },
    { 33, "Mmp Required" },
    { 0, NULL }
};

static unsigned
parse_deribit_ordersapi_order_reject_reason(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_order_reject_reason, tvb, offset, DERIBIT_ORDERSAPI_ORDER_REJECT_REASON_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_ORDER_REJECT_REASON_SIZE;
}

/* Padding 3 */
#define DERIBIT_ORDERSAPI_PADDING_3_SIZE 3

static unsigned
parse_deribit_ordersapi_padding_3(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    if (deribit_ordersapi_show_padding) {
        proto_tree_add_item(tree, hf_deribit_ordersapi_padding_3, tvb, offset, DERIBIT_ORDERSAPI_PADDING_3_SIZE, ENC_NA);
    }

    return offset + DERIBIT_ORDERSAPI_PADDING_3_SIZE;
}

/* Position Move Reason */
#define DERIBIT_ORDERSAPI_POSITION_MOVE_REASON_SIZE 1

static const value_string deribit_ordersapi_position_move_reason_vals[] = {
    { 1, "Lsp" },
    { 2, "Adl" },
    { 0, NULL }
};

static unsigned
parse_deribit_ordersapi_position_move_reason(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_position_move_reason, tvb, offset, DERIBIT_ORDERSAPI_POSITION_MOVE_REASON_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_POSITION_MOVE_REASON_SIZE;
}

/* Price */
#define DERIBIT_ORDERSAPI_PRICE_SIZE 8

static unsigned
parse_deribit_ordersapi_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_price, tvb, offset, DERIBIT_ORDERSAPI_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_PRICE_SIZE;
}

/* Product Type */
#define DERIBIT_ORDERSAPI_PRODUCT_TYPE_SIZE 1

static const value_string deribit_ordersapi_product_type_vals[] = {
    { 0, "All" },
    { 1, "Options" },
    { 2, "Futures" },
    { 3, "Combo Futures" },
    { 4, "Combo Options" },
    { 5, "Spot" },
    { 0, NULL }
};

static unsigned
parse_deribit_ordersapi_product_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_product_type, tvb, offset, DERIBIT_ORDERSAPI_PRODUCT_TYPE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_PRODUCT_TYPE_SIZE;
}

/* Protocol Id */
#define DERIBIT_ORDERSAPI_PROTOCOL_ID_SIZE 1

static const value_string deribit_ordersapi_protocol_id_vals[] = {
    { 219, "Deribit Starbase" },
    { 0, NULL }
};

static unsigned
parse_deribit_ordersapi_protocol_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_protocol_id, tvb, offset, DERIBIT_ORDERSAPI_PROTOCOL_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_PROTOCOL_ID_SIZE;
}

/* Quantity Level */
#define DERIBIT_ORDERSAPI_QUANTITY_LEVEL_SIZE 8

static unsigned
parse_deribit_ordersapi_quantity_level(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_quantity_level, tvb, offset, DERIBIT_ORDERSAPI_QUANTITY_LEVEL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_QUANTITY_LEVEL_SIZE;
}

/* Quote Id */
#define DERIBIT_ORDERSAPI_QUOTE_ID_SIZE 8

static unsigned
parse_deribit_ordersapi_quote_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_quote_id, tvb, offset, DERIBIT_ORDERSAPI_QUOTE_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_QUOTE_ID_SIZE;
}

static unsigned
parse_deribit_ordersapi_reason_data(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset, unsigned size)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_reason_data, tvb, offset, size, ENC_ASCII);

    return offset + size;
}

/* Reason Length */
#define DERIBIT_ORDERSAPI_REASON_LENGTH_SIZE 1

static unsigned
parse_deribit_ordersapi_reason_length(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_reason_length, tvb, offset, DERIBIT_ORDERSAPI_REASON_LENGTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_REASON_LENGTH_SIZE;
}

/* Receive Time */
#define DERIBIT_ORDERSAPI_RECEIVE_TIME_SIZE 8

static unsigned
parse_deribit_ordersapi_receive_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_receive_time, tvb, offset, DERIBIT_ORDERSAPI_RECEIVE_TIME_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_RECEIVE_TIME_SIZE;
}

/* Ref Sequence Number */
#define DERIBIT_ORDERSAPI_REF_SEQUENCE_NUMBER_SIZE 8

static unsigned
parse_deribit_ordersapi_ref_sequence_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_ref_sequence_number, tvb, offset, DERIBIT_ORDERSAPI_REF_SEQUENCE_NUMBER_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_REF_SEQUENCE_NUMBER_SIZE;
}

/* Reject Reason */
#define DERIBIT_ORDERSAPI_REJECT_REASON_SIZE 1

static const value_string deribit_ordersapi_reject_reason_vals[] = {
    { 1, "Invalid Schema Id" },
    { 2, "Invalid Template Id" },
    { 3, "Invalid Block Length" },
    { 4, "Invalid Field Value" },
    { 5, "Message Disabled" },
    { 6, "Gateway Not Active" },
    { 7, "Message Not Permitted" },
    { 0, NULL }
};

static unsigned
parse_deribit_ordersapi_reject_reason(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_reject_reason, tvb, offset, DERIBIT_ORDERSAPI_REJECT_REASON_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_REJECT_REASON_SIZE;
}

/* Reset Seq Num */
#define DERIBIT_ORDERSAPI_RESET_SEQ_NUM_SIZE 1

static const value_string deribit_ordersapi_reset_seq_num_vals[] = {
    { 0, "False" },
    { 1, "True" },
    { 0, NULL }
};

static unsigned
parse_deribit_ordersapi_reset_seq_num(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_reset_seq_num, tvb, offset, DERIBIT_ORDERSAPI_RESET_SEQ_NUM_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_RESET_SEQ_NUM_SIZE;
}

/* Role */
#define DERIBIT_ORDERSAPI_ROLE_SIZE 1

static const value_string deribit_ordersapi_role_vals[] = {
    { 1, "Taker" },
    { 2, "Maker" },
    { 0, NULL }
};

static unsigned
parse_deribit_ordersapi_role(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_role, tvb, offset, DERIBIT_ORDERSAPI_ROLE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_ROLE_SIZE;
}

/* Schema Version */
#define DERIBIT_ORDERSAPI_SCHEMA_VERSION_SIZE 2

static unsigned
parse_deribit_ordersapi_schema_version(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_schema_version, tvb, offset, DERIBIT_ORDERSAPI_SCHEMA_VERSION_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_SCHEMA_VERSION_SIZE;
}

/* Secret */
#define DERIBIT_ORDERSAPI_SECRET_SIZE 48

static unsigned
parse_deribit_ordersapi_secret(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_secret, tvb, offset, DERIBIT_ORDERSAPI_SECRET_SIZE, ENC_ASCII);

    return offset + DERIBIT_ORDERSAPI_SECRET_SIZE;
}

/* Self Match Prevention Id */
#define DERIBIT_ORDERSAPI_SELF_MATCH_PREVENTION_ID_SIZE 8

static unsigned
parse_deribit_ordersapi_self_match_prevention_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_self_match_prevention_id, tvb, offset, DERIBIT_ORDERSAPI_SELF_MATCH_PREVENTION_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_SELF_MATCH_PREVENTION_ID_SIZE;
}

/* Self Trading Mode */
#define DERIBIT_ORDERSAPI_SELF_TRADING_MODE_SIZE 1

static const value_string deribit_ordersapi_self_trading_mode_vals[] = {
    { 0, "Cancel Taker" },
    { 1, "Cancel Maker" },
    { 0, NULL }
};

static unsigned
parse_deribit_ordersapi_self_trading_mode(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_self_trading_mode, tvb, offset, DERIBIT_ORDERSAPI_SELF_TRADING_MODE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_SELF_TRADING_MODE_SIZE;
}

/* Send Time Ns */
#define DERIBIT_ORDERSAPI_SEND_TIME_NS_SIZE 8

static unsigned
parse_deribit_ordersapi_send_time_ns(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_send_time_ns, tvb, offset, DERIBIT_ORDERSAPI_SEND_TIME_NS_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_SEND_TIME_NS_SIZE;
}

/* Sequence Number */
#define DERIBIT_ORDERSAPI_SEQUENCE_NUMBER_SIZE 8

static unsigned
parse_deribit_ordersapi_sequence_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_sequence_number, tvb, offset, DERIBIT_ORDERSAPI_SEQUENCE_NUMBER_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_SEQUENCE_NUMBER_SIZE;
}

/* Session Cancel On Disconnect */
#define DERIBIT_ORDERSAPI_SESSION_CANCEL_ON_DISCONNECT_SIZE 1

static const value_string deribit_ordersapi_session_cancel_on_disconnect_vals[] = {
    { 0, "False" },
    { 1, "True" },
    { 0, NULL }
};

static unsigned
parse_deribit_ordersapi_session_cancel_on_disconnect(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_session_cancel_on_disconnect, tvb, offset, DERIBIT_ORDERSAPI_SESSION_CANCEL_ON_DISCONNECT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_SESSION_CANCEL_ON_DISCONNECT_SIZE;
}

/* Side */
#define DERIBIT_ORDERSAPI_SIDE_SIZE 1

static const value_string deribit_ordersapi_side_vals[] = {
    { 1, "Buy" },
    { 0, "Both" },
    { -1, "Sell" },
    { 0, NULL }
};

static unsigned
parse_deribit_ordersapi_side(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_side, tvb, offset, DERIBIT_ORDERSAPI_SIDE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_SIDE_SIZE;
}

/* Status */
#define DERIBIT_ORDERSAPI_STATUS_SIZE 1

static const value_string deribit_ordersapi_status_vals[] = {
    { 1, "Active" },
    { 2, "Filled" },
    { 3, "Canceled" },
    { 4, "Queued" },
    { 0, NULL }
};

static unsigned
parse_deribit_ordersapi_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_status, tvb, offset, DERIBIT_ORDERSAPI_STATUS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_STATUS_SIZE;
}

/* Template Id values the dispatch switches on */
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGON                              1
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGON_CONF                         2
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGOUT                             4
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGGED_OUT                         5
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_HEARTBEAT                          10
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_TEST_REQUEST                       11
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_RESEND_REQUEST                     20
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_GAP_FILL                           21
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_REJECT                             30
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_REQUEST                  100
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_REQUEST                110
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REQUEST               120
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_BY_ID_REQUEST         125
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_REQUEST                 130
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_REQUEST                140
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_CANCEL_REQUEST          145
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_REQUEST  155
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_REQUEST      156
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_RESPONSE                 200
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_REJECT                   202
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_RESPONSE               210
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_REJECT                 212
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_RESPONSE              220
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT                222
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_RESPONSE                230
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_REJECT                  232
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_RESPONSE               240
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_REJECT                 242
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_RESPONSE 280
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_REJECT   281
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_RESPONSE     282
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_REJECT       283
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED                       300
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_CANCELED                    310
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDER_PLACED                       312
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_ORDERS_PLACED           314
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_MMP_TRIGGERED           320
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_MMP_TRIGGERED               322
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_MMP_UNFROZEN            324
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_MMP_UNFROZEN                326
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_POSITION_MOVED                     330

/* Template Id */
#define DERIBIT_ORDERSAPI_TEMPLATE_ID_SIZE 2

static const value_string deribit_ordersapi_template_id_vals[] = {
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGON, "Logon Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGON_CONF, "Logon Conf Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGOUT, "Logout Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGGED_OUT, "Logged Out Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_HEARTBEAT, "Heartbeat Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_TEST_REQUEST, "Test Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_RESEND_REQUEST, "Resend Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GAP_FILL, "Gap Fill Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_REJECT, "Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_REQUEST, "New Order Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_REQUEST, "Amend Order Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REQUEST, "Cancel Order Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_BY_ID_REQUEST, "Cancel Order By Id Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_REQUEST, "Mass Quote Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_REQUEST, "Mass Cancel Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_CANCEL_REQUEST, "Mass Quote Cancel Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_REQUEST, "Get Mass Quote Mmp Status Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_REQUEST, "Get Orders Mmp Status Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_RESPONSE, "New Order Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_REJECT, "New Order Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_RESPONSE, "Amend Order Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_REJECT, "Amend Order Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_RESPONSE, "Cancel Order Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT, "Cancel Order Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_RESPONSE, "Mass Quote Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_REJECT, "Mass Quote Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_RESPONSE, "Mass Cancel Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_REJECT, "Mass Cancel Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_RESPONSE, "Get Mass Quote Mmp Status Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_REJECT, "Get Mass Quote Mmp Status Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_RESPONSE, "Get Orders Mmp Status Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_REJECT, "Get Orders Mmp Status Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED, "Order Filled Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_CANCELED, "Orders Canceled Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDER_PLACED, "Order Placed Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_ORDERS_PLACED, "Mass Quote Orders Placed Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_MMP_TRIGGERED, "Mass Quote Mmp Triggered Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_MMP_TRIGGERED, "Orders Mmp Triggered Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_MMP_UNFROZEN, "Mass Quote Mmp Unfrozen Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_MMP_UNFROZEN, "Orders Mmp Unfrozen Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_POSITION_MOVED, "Position Moved Message" },
    { 0, NULL }
};

static unsigned
parse_deribit_ordersapi_template_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_template_id, tvb, offset, DERIBIT_ORDERSAPI_TEMPLATE_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_TEMPLATE_ID_SIZE;
}

/* Time In Force */
#define DERIBIT_ORDERSAPI_TIME_IN_FORCE_SIZE 1

static unsigned
parse_deribit_ordersapi_time_in_force(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_time_in_force, tvb, offset, DERIBIT_ORDERSAPI_TIME_IN_FORCE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_TIME_IN_FORCE_SIZE;
}

/* Timestamp */
#define DERIBIT_ORDERSAPI_TIMESTAMP_SIZE 8

static unsigned
parse_deribit_ordersapi_timestamp(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_timestamp, tvb, offset, DERIBIT_ORDERSAPI_TIMESTAMP_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_TIMESTAMP_SIZE;
}

/* To Sequence Number */
#define DERIBIT_ORDERSAPI_TO_SEQUENCE_NUMBER_SIZE 8

static unsigned
parse_deribit_ordersapi_to_sequence_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_to_sequence_number, tvb, offset, DERIBIT_ORDERSAPI_TO_SEQUENCE_NUMBER_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_TO_SEQUENCE_NUMBER_SIZE;
}

/* Total Order Count */
#define DERIBIT_ORDERSAPI_TOTAL_ORDER_COUNT_SIZE 4

static unsigned
parse_deribit_ordersapi_total_order_count(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_total_order_count, tvb, offset, DERIBIT_ORDERSAPI_TOTAL_ORDER_COUNT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_TOTAL_ORDER_COUNT_SIZE;
}

/* Trigger */
#define DERIBIT_ORDERSAPI_TRIGGER_SIZE 1

static const value_string deribit_ordersapi_trigger_vals[] = {
    { 0, "Quantity" },
    { 1, "Delta" },
    { 2, "Vega" },
    { 0, NULL }
};

static unsigned
parse_deribit_ordersapi_trigger(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_trigger, tvb, offset, DERIBIT_ORDERSAPI_TRIGGER_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_TRIGGER_SIZE;
}

/* Vega Level */
#define DERIBIT_ORDERSAPI_VEGA_LEVEL_SIZE 8

static unsigned
parse_deribit_ordersapi_vega_level(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_deribit_ordersapi_vega_level, tvb, offset, DERIBIT_ORDERSAPI_VEGA_LEVEL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_VEGA_LEVEL_SIZE;
}

/*
 * Deribit OrdersApi Structs
 */

/* Session Flags */
#define DERIBIT_ORDERSAPI_SESSION_FLAGS_SIZE 1

static int * const deribit_ordersapi_session_flags_fields[] = {
    &hf_deribit_ordersapi_reserved_bits,
    &hf_deribit_ordersapi_is_resend,
    NULL
};

static unsigned
parse_deribit_ordersapi_session_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_deribit_ordersapi_session_flags,
        ett_deribit_ordersapi_session_flags, deribit_ordersapi_session_flags_fields, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_SESSION_FLAGS_SIZE;
}

/* Flags Order Flags */
#define DERIBIT_ORDERSAPI_FLAGS_ORDER_FLAGS_SIZE 2

static int * const deribit_ordersapi_flags_order_flags_fields[] = {
    &hf_deribit_ordersapi_reserved_7_to_16,
    &hf_deribit_ordersapi_reset_mmp,
    &hf_deribit_ordersapi_mmp,
    &hf_deribit_ordersapi_market_limit,
    &hf_deribit_ordersapi_post_only_reject,
    &hf_deribit_ordersapi_post_only,
    &hf_deribit_ordersapi_cancel_on_disconnect,
    NULL
};

static unsigned
parse_deribit_ordersapi_flags_order_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_deribit_ordersapi_flags_order_flags,
        ett_deribit_ordersapi_flags_order_flags, deribit_ordersapi_flags_order_flags_fields, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_FLAGS_ORDER_FLAGS_SIZE;
}

/* Flags Replace Order Flags */
#define DERIBIT_ORDERSAPI_FLAGS_REPLACE_ORDER_FLAGS_SIZE 2

static int * const deribit_ordersapi_flags_replace_order_flags_fields[] = {
    &hf_deribit_ordersapi_reserved_4_to_16,
    &hf_deribit_ordersapi_post_only_reject,
    &hf_deribit_ordersapi_post_only,
    &hf_deribit_ordersapi_unused_bit_1,
    NULL
};

static unsigned
parse_deribit_ordersapi_flags_replace_order_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_deribit_ordersapi_flags_replace_order_flags,
        ett_deribit_ordersapi_flags_replace_order_flags, deribit_ordersapi_flags_replace_order_flags_fields, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_FLAGS_REPLACE_ORDER_FLAGS_SIZE;
}

/* Flags Mass Quote Flags */
#define DERIBIT_ORDERSAPI_FLAGS_MASS_QUOTE_FLAGS_SIZE 1

static int * const deribit_ordersapi_flags_mass_quote_flags_fields[] = {
    &hf_deribit_ordersapi_reserved_2_to_8,
    &hf_deribit_ordersapi_reset_mmp,
    NULL
};

static unsigned
parse_deribit_ordersapi_flags_mass_quote_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_deribit_ordersapi_flags_mass_quote_flags,
        ett_deribit_ordersapi_flags_mass_quote_flags, deribit_ordersapi_flags_mass_quote_flags_fields, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_FLAGS_MASS_QUOTE_FLAGS_SIZE;
}

/* Bid Flags */
#define DERIBIT_ORDERSAPI_BID_FLAGS_SIZE 2

static int * const deribit_ordersapi_bid_flags_fields[] = {
    &hf_deribit_ordersapi_reserved_7_to_16,
    &hf_deribit_ordersapi_reset_mmp,
    &hf_deribit_ordersapi_mmp,
    &hf_deribit_ordersapi_market_limit,
    &hf_deribit_ordersapi_post_only_reject,
    &hf_deribit_ordersapi_post_only,
    &hf_deribit_ordersapi_cancel_on_disconnect,
    NULL
};

static unsigned
parse_deribit_ordersapi_bid_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_deribit_ordersapi_bid_flags,
        ett_deribit_ordersapi_bid_flags, deribit_ordersapi_bid_flags_fields, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_BID_FLAGS_SIZE;
}

/* Ask Flags */
#define DERIBIT_ORDERSAPI_ASK_FLAGS_SIZE 2

static int * const deribit_ordersapi_ask_flags_fields[] = {
    &hf_deribit_ordersapi_reserved_7_to_16,
    &hf_deribit_ordersapi_reset_mmp,
    &hf_deribit_ordersapi_mmp,
    &hf_deribit_ordersapi_market_limit,
    &hf_deribit_ordersapi_post_only_reject,
    &hf_deribit_ordersapi_post_only,
    &hf_deribit_ordersapi_cancel_on_disconnect,
    NULL
};

static unsigned
parse_deribit_ordersapi_ask_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_deribit_ordersapi_ask_flags,
        ett_deribit_ordersapi_ask_flags, deribit_ordersapi_ask_flags_fields, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_ASK_FLAGS_SIZE;
}

/* Flags Order Flags */
#define DERIBIT_ORDERSAPI_FLAGS_ORDER_FLAGS_V15_SIZE 2

static int * const deribit_ordersapi_flags_order_flags_v15_fields[] = {
    &hf_deribit_ordersapi_reserved_7_to_16,
    &hf_deribit_ordersapi_reset_mmp,
    &hf_deribit_ordersapi_mmp,
    &hf_deribit_ordersapi_market_limit,
    &hf_deribit_ordersapi_post_only_reject,
    &hf_deribit_ordersapi_post_only,
    &hf_deribit_ordersapi_cancel_on_disconnect,
    NULL
};

static unsigned
parse_deribit_ordersapi_flags_order_flags_v15(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_deribit_ordersapi_flags_order_flags_v15,
        ett_deribit_ordersapi_flags_order_flags_v15, deribit_ordersapi_flags_order_flags_v15_fields, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_FLAGS_ORDER_FLAGS_V15_SIZE;
}

/* Flags Fill Flags */
#define DERIBIT_ORDERSAPI_FLAGS_FILL_FLAGS_SIZE 1

static int * const deribit_ordersapi_flags_fill_flags_fields[] = {
    &hf_deribit_ordersapi_reserved_4_to_8,
    &hf_deribit_ordersapi_is_liquidation,
    &hf_deribit_ordersapi_is_fully_filled,
    &hf_deribit_ordersapi_is_quote,
    NULL
};

static unsigned
parse_deribit_ordersapi_flags_fill_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_deribit_ordersapi_flags_fill_flags,
        ett_deribit_ordersapi_flags_fill_flags, deribit_ordersapi_flags_fill_flags_fields, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_FLAGS_FILL_FLAGS_SIZE;
}

/* Flags Multi Part Event Flags */
#define DERIBIT_ORDERSAPI_FLAGS_MULTI_PART_EVENT_FLAGS_SIZE 1

static int * const deribit_ordersapi_flags_multi_part_event_flags_fields[] = {
    &hf_deribit_ordersapi_reserved_2_to_8,
    &hf_deribit_ordersapi_is_last_message,
    NULL
};

static unsigned
parse_deribit_ordersapi_flags_multi_part_event_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_deribit_ordersapi_flags_multi_part_event_flags,
        ett_deribit_ordersapi_flags_multi_part_event_flags, deribit_ordersapi_flags_multi_part_event_flags_fields, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_FLAGS_MULTI_PART_EVENT_FLAGS_SIZE;
}

/* Flags Cancel Flags */
#define DERIBIT_ORDERSAPI_FLAGS_CANCEL_FLAGS_SIZE 1

static int * const deribit_ordersapi_flags_cancel_flags_fields[] = {
    &hf_deribit_ordersapi_reserved_2_to_8,
    &hf_deribit_ordersapi_is_quote,
    NULL
};

static unsigned
parse_deribit_ordersapi_flags_cancel_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_deribit_ordersapi_flags_cancel_flags,
        ett_deribit_ordersapi_flags_cancel_flags, deribit_ordersapi_flags_cancel_flags_fields, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_FLAGS_CANCEL_FLAGS_SIZE;
}

/* Flags Fill Flags */
#define DERIBIT_ORDERSAPI_FLAGS_FILL_FLAGS_V14_SIZE 1

static int * const deribit_ordersapi_flags_fill_flags_v14_fields[] = {
    &hf_deribit_ordersapi_reserved_3_to_8,
    &hf_deribit_ordersapi_is_fully_filled,
    &hf_deribit_ordersapi_is_quote,
    NULL
};

static unsigned
parse_deribit_ordersapi_flags_fill_flags_v14(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_deribit_ordersapi_flags_fill_flags_v14,
        ett_deribit_ordersapi_flags_fill_flags_v14, deribit_ordersapi_flags_fill_flags_v14_fields, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_FLAGS_FILL_FLAGS_V14_SIZE;
}

/* Flags Order Flags */
#define DERIBIT_ORDERSAPI_FLAGS_ORDER_FLAGS_V10_SIZE 2

static int * const deribit_ordersapi_flags_order_flags_v10_fields[] = {
    &hf_deribit_ordersapi_reserved_7_to_16,
    &hf_deribit_ordersapi_reset_mmp,
    &hf_deribit_ordersapi_mmp,
    &hf_deribit_ordersapi_market_limit,
    &hf_deribit_ordersapi_post_only_reject,
    &hf_deribit_ordersapi_post_only,
    &hf_deribit_ordersapi_unused_bit_1,
    NULL
};

static unsigned
parse_deribit_ordersapi_flags_order_flags_v10(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_deribit_ordersapi_flags_order_flags_v10,
        ett_deribit_ordersapi_flags_order_flags_v10, deribit_ordersapi_flags_order_flags_v10_fields, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_FLAGS_ORDER_FLAGS_V10_SIZE;
}

/* Bid Flags */
#define DERIBIT_ORDERSAPI_BID_FLAGS_V10_SIZE 2

static int * const deribit_ordersapi_bid_flags_v10_fields[] = {
    &hf_deribit_ordersapi_reserved_7_to_16,
    &hf_deribit_ordersapi_reset_mmp,
    &hf_deribit_ordersapi_mmp,
    &hf_deribit_ordersapi_market_limit,
    &hf_deribit_ordersapi_post_only_reject,
    &hf_deribit_ordersapi_post_only,
    &hf_deribit_ordersapi_unused_bit_1,
    NULL
};

static unsigned
parse_deribit_ordersapi_bid_flags_v10(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_deribit_ordersapi_bid_flags_v10,
        ett_deribit_ordersapi_bid_flags_v10, deribit_ordersapi_bid_flags_v10_fields, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_BID_FLAGS_V10_SIZE;
}

/* Ask Flags */
#define DERIBIT_ORDERSAPI_ASK_FLAGS_V10_SIZE 2

static int * const deribit_ordersapi_ask_flags_v10_fields[] = {
    &hf_deribit_ordersapi_reserved_7_to_16,
    &hf_deribit_ordersapi_reset_mmp,
    &hf_deribit_ordersapi_mmp,
    &hf_deribit_ordersapi_market_limit,
    &hf_deribit_ordersapi_post_only_reject,
    &hf_deribit_ordersapi_post_only,
    &hf_deribit_ordersapi_unused_bit_1,
    NULL
};

static unsigned
parse_deribit_ordersapi_ask_flags_v10(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_deribit_ordersapi_ask_flags_v10,
        ett_deribit_ordersapi_ask_flags_v10, deribit_ordersapi_ask_flags_v10_fields, ENC_LITTLE_ENDIAN);

    return offset + DERIBIT_ORDERSAPI_ASK_FLAGS_V10_SIZE;
}

/* Message and group dissect methods */
static unsigned dissect_deribit_ordersapi_message_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_logon(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_logon_conf(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_logout(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_reason(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_logged_out(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_heartbeat(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_test_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_resend_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_gap_fill(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_details(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_new_order_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_quantity(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_show_qty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_amend_order_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_cancel_order_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_cancel_order_by_id_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_mass_quote_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_mass_quote_request_message_quotes_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_group_size_encoding(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_mass_quote_request_message_quotes_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_deribit_ordersapi_bid_qty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_ask_qty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_mass_cancel_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_mass_quote_cancel_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_get_mass_quote_mmp_status_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_get_orders_mmp_status_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_new_order_response(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_total_filled(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_visible_qty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_new_order_response_message_fills_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_new_order_response_message_fills_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_deribit_ordersapi_fill_qty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_new_order_response_message_legs_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_new_order_response_message_legs_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_deribit_ordersapi_new_order_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_amend_order_response(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_amend_order_response_message_fills_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_amend_order_response_message_fills_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_deribit_ordersapi_amend_order_response_message_legs_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_amend_order_response_message_legs_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_deribit_ordersapi_amend_order_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_cancel_order_response(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_quantity_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_total_filled_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_cancel_order_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_mass_quote_response(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_mass_quote_response_message_quotes_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_mass_quote_response_message_quotes_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_deribit_ordersapi_bid_filled_qty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_ask_filled_qty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_mass_quote_response_message_bid_fills_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_mass_quote_response_message_bid_fills_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_deribit_ordersapi_mass_quote_response_message_ask_fills_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_mass_quote_response_message_ask_fills_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_deribit_ordersapi_mass_quote_response_message_legs_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_mass_quote_response_message_legs_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_deribit_ordersapi_mass_quote_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_mass_cancel_response(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_mass_cancel_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_get_mass_quote_mmp_status_response(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_get_mass_quote_mmp_status_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_get_orders_mmp_status_response(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_get_orders_mmp_status_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_order_filled(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_order_filled_message_fills_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_order_filled_message_fills_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_deribit_ordersapi_order_filled_message_legs_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_order_filled_message_legs_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_deribit_ordersapi_orders_canceled(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_orders_canceled_message_orders_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_orders_canceled_message_orders_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_deribit_ordersapi_order_placed(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_order_placed_message_fills_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_order_placed_message_fills_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_deribit_ordersapi_order_placed_message_legs_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_order_placed_message_legs_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_deribit_ordersapi_mass_quote_orders_placed(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_mass_quote_orders_placed_message_orders_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_mass_quote_orders_placed_message_orders_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_deribit_ordersapi_mass_quote_orders_placed_message_fills_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_mass_quote_orders_placed_message_fills_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_deribit_ordersapi_mass_quote_orders_placed_message_legs_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_mass_quote_orders_placed_message_legs_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_deribit_ordersapi_mass_quote_mmp_triggered(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_orders_mmp_triggered(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_mass_quote_mmp_unfrozen(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_orders_mmp_unfrozen(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_position_moved(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_logon_v14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_new_order_response_v14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_cancel_order_response_v14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_order_filled_v14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_order_filled_message_fills_groups_v14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_order_filled_message_fills_group_v14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_deribit_ordersapi_logon_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_logon_conf_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_new_order_response_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_cancel_order_response_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_order_filled_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_logon_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_logon_conf_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_new_order_request_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_mass_quote_request_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_mass_quote_request_message_quotes_groups_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_mass_quote_request_message_quotes_group_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index);
static unsigned dissect_deribit_ordersapi_new_order_response_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_cancel_order_response_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_order_filled_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_order_placed_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_logon_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_logon_conf_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_new_order_request_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_mass_quote_request_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_new_order_response_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_cancel_order_response_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_order_filled_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_order_placed_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_deribit_ordersapi_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_deribit_ordersapi_payload_v14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_deribit_ordersapi_payload_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_deribit_ordersapi_payload_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_deribit_ordersapi_payload_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);

/* Message Header */
static unsigned
dissect_deribit_ordersapi_message_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_headers) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_message_header, &item, "Message Header");
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_protocol_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_session_flags(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_message_length(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_template_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_schema_version(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_sequence_number(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_last_processed_seq_no(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_send_time_ns(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Logon Message */
static unsigned
dissect_deribit_ordersapi_logon(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_client_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_secret(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_reset_seq_num(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_schema_version(tvb, pinfo, tree, offset);

    /* Session Cancel On Disconnect: left out where the message ends before it */
    if (tvb_reported_length_remaining(tvb, offset) > 0) {
        offset = parse_deribit_ordersapi_session_cancel_on_disconnect(tvb, pinfo, tree, offset);
    }

    /* Liquidation Notifications: left out where the message ends before it */
    if (tvb_reported_length_remaining(tvb, offset) > 0) {
        offset = parse_deribit_ordersapi_liquidation_notifications(tvb, pinfo, tree, offset);
    }

    return offset;
}

/* Logon Conf Message */
static unsigned
dissect_deribit_ordersapi_logon_conf(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_heartbeat_interval_seconds(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_schema_version(tvb, pinfo, tree, offset);

    return offset;
}

/* Logout Message */
static unsigned
dissect_deribit_ordersapi_logout(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_deribit_ordersapi_reason(tvb, pinfo, tree, offset);

    return offset;
}

/* Reason */
static unsigned
dissect_deribit_ordersapi_reason(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_reason, &item, "Reason");
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_reason_length(tvb, pinfo, group, offset);

    /* Reason Data: spans Reason Length */
    uint32_t reason_data = tvb_get_uint8(tvb, start);

    if (reason_data > 0) {
        offset = parse_deribit_ordersapi_reason_data(tvb, pinfo, group, offset, reason_data);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Logged Out Message */
static unsigned
dissect_deribit_ordersapi_logged_out(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = dissect_deribit_ordersapi_reason(tvb, pinfo, tree, offset);

    return offset;
}

/* Heartbeat Message */
static unsigned
dissect_deribit_ordersapi_heartbeat(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Test Request Message */
static unsigned
dissect_deribit_ordersapi_test_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Resend Request Message */
static unsigned
dissect_deribit_ordersapi_resend_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_from_sequence_number(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_to_sequence_number(tvb, pinfo, tree, offset);

    return offset;
}

/* Gap Fill Message */
static unsigned
dissect_deribit_ordersapi_gap_fill(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_new_sequence_number(tvb, pinfo, tree, offset);

    return offset;
}

/* Reject Message */
static unsigned
dissect_deribit_ordersapi_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_ref_sequence_number(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_reject_reason(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_details(tvb, pinfo, tree, offset);

    return offset;
}

/* Details */
static unsigned
dissect_deribit_ordersapi_details(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_details, &item, "Details");
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_details_length(tvb, pinfo, group, offset);

    /* Details Data: spans Details Length */
    uint32_t details_data = tvb_get_uint8(tvb, start);

    if (details_data > 0) {
        offset = parse_deribit_ordersapi_details_data(tvb, pinfo, group, offset, details_data);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* New Order Request Message */
static unsigned
dissect_deribit_ordersapi_new_order_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_price(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_quantity(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_show_qty(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_self_match_prevention_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_side(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_time_in_force(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_flags_order_flags(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_self_trading_mode(tvb, pinfo, tree, offset);

    return offset;
}

/* Quantity */
static unsigned
dissect_deribit_ordersapi_quantity(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_quantity, &item, "Quantity");
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_mantissa(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_exponent(tvb, pinfo, group, offset);

    if (item != NULL) {
        char value[ITEM_LABEL_LENGTH];
        int64_t mantissa = (int64_t)tvb_get_letoh64(tvb, start);
        int exponent = (int)(int8_t)tvb_get_uint8(tvb, start + 8);

        deribit_ordersapi_format_exponent(value, mantissa, exponent);
        proto_item_append_text(item, ": %s", value);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Show Qty */
static unsigned
dissect_deribit_ordersapi_show_qty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_show_qty, &item, "Show Qty");
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_mantissa_optional(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_exponent(tvb, pinfo, group, offset);

    if (item != NULL) {
        char value[ITEM_LABEL_LENGTH];
        int64_t mantissa = (int64_t)tvb_get_letoh64(tvb, start);
        int exponent = (int)(int8_t)tvb_get_uint8(tvb, start + 8);

        if (mantissa == INT64_MIN) {
            proto_item_append_text(item, ": %s", "No Value");
        }
        else {
            deribit_ordersapi_format_exponent(value, mantissa, exponent);
            proto_item_append_text(item, ": %s", value);
        }
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Amend Order Request Message */
static unsigned
dissect_deribit_ordersapi_amend_order_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_price(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_quantity(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_show_qty(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_flags_replace_order_flags(tvb, pinfo, tree, offset);

    return offset;
}

/* Cancel Order Request Message */
static unsigned
dissect_deribit_ordersapi_cancel_order_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Cancel Order By Id Request Message */
static unsigned
dissect_deribit_ordersapi_cancel_order_by_id_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Mass Quote Request Message */
static unsigned
dissect_deribit_ordersapi_mass_quote_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_quote_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_mmp_group_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_self_match_prevention_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_flags_mass_quote_flags(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_mass_quote_request_message_quotes_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Mass Quote Request Message Quotes Groups */
static unsigned
dissect_deribit_ordersapi_mass_quote_request_message_quotes_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_request_message_quotes_groups, &item, "Mass Quote Request Message Quotes Groups");
    }

    unsigned start = offset;

    offset = dissect_deribit_ordersapi_group_size_encoding(tvb, pinfo, group, offset);

    /* Mass Quote Request Message Quotes Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_letohs(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_deribit_ordersapi_mass_quote_request_message_quotes_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Group Size Encoding */
static unsigned
dissect_deribit_ordersapi_group_size_encoding(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_group_size_encoding, &item, "Group Size Encoding");
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_block_length(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_num_in_group(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mass Quote Request Message Quotes Group */
static unsigned
dissect_deribit_ordersapi_mass_quote_request_message_quotes_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        if (deribit_ordersapi_pref_show_indexes) {
            group = proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_request_message_quotes_group, &item, "Mass Quote Request Message Quotes Group %u", index);
        } else {
            group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_request_message_quotes_group, &item, "Mass Quote Request Message Quotes Group");
        }
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_bid_price_optional(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_ask_price_optional(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_bid_qty(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_ask_qty(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_bid_flags(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_ask_flags(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Bid Qty */
static unsigned
dissect_deribit_ordersapi_bid_qty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_bid_qty, &item, "Bid Qty");
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_mantissa(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_exponent(tvb, pinfo, group, offset);

    if (item != NULL) {
        char value[ITEM_LABEL_LENGTH];
        int64_t mantissa = (int64_t)tvb_get_letoh64(tvb, start);
        int exponent = (int)(int8_t)tvb_get_uint8(tvb, start + 8);

        deribit_ordersapi_format_exponent(value, mantissa, exponent);
        proto_item_append_text(item, ": %s", value);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Ask Qty */
static unsigned
dissect_deribit_ordersapi_ask_qty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_ask_qty, &item, "Ask Qty");
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_mantissa(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_exponent(tvb, pinfo, group, offset);

    if (item != NULL) {
        char value[ITEM_LABEL_LENGTH];
        int64_t mantissa = (int64_t)tvb_get_letoh64(tvb, start);
        int exponent = (int)(int8_t)tvb_get_uint8(tvb, start + 8);

        deribit_ordersapi_format_exponent(value, mantissa, exponent);
        proto_item_append_text(item, ": %s", value);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mass Cancel Request Message */
static unsigned
dissect_deribit_ordersapi_mass_cancel_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_currency_pair_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_instrument_id_optional(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_product_type(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_side(tvb, pinfo, tree, offset);

    return offset;
}

/* Mass Quote Cancel Request Message */
static unsigned
dissect_deribit_ordersapi_mass_quote_cancel_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_mmp_group_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_side(tvb, pinfo, tree, offset);

    return offset;
}

/* Get Mass Quote Mmp Status Request Message */
static unsigned
dissect_deribit_ordersapi_get_mass_quote_mmp_status_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_mmp_group_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Get Orders Mmp Status Request Message */
static unsigned
dissect_deribit_ordersapi_get_orders_mmp_status_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_currency_pair_id(tvb, pinfo, tree, offset);

    return offset;
}

/* New Order Response Message */
static unsigned
dissect_deribit_ordersapi_new_order_response(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;

    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_price(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_quantity(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_total_filled(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_visible_qty(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_receive_time(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_side(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_status(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_cancel_reason(tvb, pinfo, tree, offset);

    /* Flags Order Flags: present where Schema Version > 18 */
    if (tvb_get_letohs(tvb, start - 26) > 18) {
        offset = parse_deribit_ordersapi_flags_order_flags_v15(tvb, pinfo, tree, offset);
    }

    offset = dissect_deribit_ordersapi_new_order_response_message_fills_groups(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_new_order_response_message_legs_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Total Filled */
static unsigned
dissect_deribit_ordersapi_total_filled(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_total_filled, &item, "Total Filled");
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_mantissa(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_exponent(tvb, pinfo, group, offset);

    if (item != NULL) {
        char value[ITEM_LABEL_LENGTH];
        int64_t mantissa = (int64_t)tvb_get_letoh64(tvb, start);
        int exponent = (int)(int8_t)tvb_get_uint8(tvb, start + 8);

        deribit_ordersapi_format_exponent(value, mantissa, exponent);
        proto_item_append_text(item, ": %s", value);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Visible Qty */
static unsigned
dissect_deribit_ordersapi_visible_qty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_visible_qty, &item, "Visible Qty");
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_mantissa(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_exponent(tvb, pinfo, group, offset);

    if (item != NULL) {
        char value[ITEM_LABEL_LENGTH];
        int64_t mantissa = (int64_t)tvb_get_letoh64(tvb, start);
        int exponent = (int)(int8_t)tvb_get_uint8(tvb, start + 8);

        deribit_ordersapi_format_exponent(value, mantissa, exponent);
        proto_item_append_text(item, ": %s", value);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* New Order Response Message Fills Groups */
static unsigned
dissect_deribit_ordersapi_new_order_response_message_fills_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_new_order_response_message_fills_groups, &item, "New Order Response Message Fills Groups");
    }

    unsigned start = offset;

    offset = dissect_deribit_ordersapi_group_size_encoding(tvb, pinfo, group, offset);

    /* New Order Response Message Fills Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_letohs(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_deribit_ordersapi_new_order_response_message_fills_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* New Order Response Message Fills Group */
static unsigned
dissect_deribit_ordersapi_new_order_response_message_fills_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        if (deribit_ordersapi_pref_show_indexes) {
            group = proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_deribit_ordersapi_new_order_response_message_fills_group, &item, "New Order Response Message Fills Group %u", index);
        } else {
            group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_new_order_response_message_fills_group, &item, "New Order Response Message Fills Group");
        }
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_match_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_fill_price(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_fill_qty(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Fill Qty */
static unsigned
dissect_deribit_ordersapi_fill_qty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_fill_qty, &item, "Fill Qty");
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_mantissa(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_exponent(tvb, pinfo, group, offset);

    if (item != NULL) {
        char value[ITEM_LABEL_LENGTH];
        int64_t mantissa = (int64_t)tvb_get_letoh64(tvb, start);
        int exponent = (int)(int8_t)tvb_get_uint8(tvb, start + 8);

        deribit_ordersapi_format_exponent(value, mantissa, exponent);
        proto_item_append_text(item, ": %s", value);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* New Order Response Message Legs Groups */
static unsigned
dissect_deribit_ordersapi_new_order_response_message_legs_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_new_order_response_message_legs_groups, &item, "New Order Response Message Legs Groups");
    }

    unsigned start = offset;

    offset = dissect_deribit_ordersapi_group_size_encoding(tvb, pinfo, group, offset);

    /* New Order Response Message Legs Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_letohs(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_deribit_ordersapi_new_order_response_message_legs_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* New Order Response Message Legs Group */
static unsigned
dissect_deribit_ordersapi_new_order_response_message_legs_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        if (deribit_ordersapi_pref_show_indexes) {
            group = proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_deribit_ordersapi_new_order_response_message_legs_group, &item, "New Order Response Message Legs Group %u", index);
        } else {
            group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_new_order_response_message_legs_group, &item, "New Order Response Message Legs Group");
        }
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_match_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_fill_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_fill_price(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_fill_qty(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_leg_side(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* New Order Reject Message */
static unsigned
dissect_deribit_ordersapi_new_order_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_order_reject_reason(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_details(tvb, pinfo, tree, offset);

    return offset;
}

/* Amend Order Response Message */
static unsigned
dissect_deribit_ordersapi_amend_order_response(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_price(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_quantity(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_total_filled(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_visible_qty(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_receive_time(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_status(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_cancel_reason(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_amend_order_response_message_fills_groups(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_amend_order_response_message_legs_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Amend Order Response Message Fills Groups */
static unsigned
dissect_deribit_ordersapi_amend_order_response_message_fills_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_amend_order_response_message_fills_groups, &item, "Amend Order Response Message Fills Groups");
    }

    unsigned start = offset;

    offset = dissect_deribit_ordersapi_group_size_encoding(tvb, pinfo, group, offset);

    /* Amend Order Response Message Fills Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_letohs(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_deribit_ordersapi_amend_order_response_message_fills_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Amend Order Response Message Fills Group */
static unsigned
dissect_deribit_ordersapi_amend_order_response_message_fills_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        if (deribit_ordersapi_pref_show_indexes) {
            group = proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_deribit_ordersapi_amend_order_response_message_fills_group, &item, "Amend Order Response Message Fills Group %u", index);
        } else {
            group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_amend_order_response_message_fills_group, &item, "Amend Order Response Message Fills Group");
        }
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_match_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_fill_price(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_fill_qty(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Amend Order Response Message Legs Groups */
static unsigned
dissect_deribit_ordersapi_amend_order_response_message_legs_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_amend_order_response_message_legs_groups, &item, "Amend Order Response Message Legs Groups");
    }

    unsigned start = offset;

    offset = dissect_deribit_ordersapi_group_size_encoding(tvb, pinfo, group, offset);

    /* Amend Order Response Message Legs Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_letohs(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_deribit_ordersapi_amend_order_response_message_legs_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Amend Order Response Message Legs Group */
static unsigned
dissect_deribit_ordersapi_amend_order_response_message_legs_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        if (deribit_ordersapi_pref_show_indexes) {
            group = proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_deribit_ordersapi_amend_order_response_message_legs_group, &item, "Amend Order Response Message Legs Group %u", index);
        } else {
            group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_amend_order_response_message_legs_group, &item, "Amend Order Response Message Legs Group");
        }
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_match_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_fill_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_fill_price(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_fill_qty(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_leg_side(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Amend Order Reject Message */
static unsigned
dissect_deribit_ordersapi_amend_order_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_order_reject_reason(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_details(tvb, pinfo, tree, offset);

    return offset;
}

/* Cancel Order Response Message */
static unsigned
dissect_deribit_ordersapi_cancel_order_response(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_receive_time(tvb, pinfo, tree, offset);

    /* Quantity: left out where the message ends before it */
    if (tvb_reported_length_remaining(tvb, offset) > 0) {
        offset = dissect_deribit_ordersapi_quantity_v15(tvb, pinfo, tree, offset);
    }

    /* Total Filled: left out where the message ends before it */
    if (tvb_reported_length_remaining(tvb, offset) > 0) {
        offset = dissect_deribit_ordersapi_total_filled_v15(tvb, pinfo, tree, offset);
    }

    return offset;
}

/* Quantity */
static unsigned
dissect_deribit_ordersapi_quantity_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_quantity_v15, &item, "Quantity");
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_mantissa(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_exponent(tvb, pinfo, group, offset);

    if (item != NULL) {
        char value[ITEM_LABEL_LENGTH];
        int64_t mantissa = (int64_t)tvb_get_letoh64(tvb, start);
        int exponent = (int)(int8_t)tvb_get_uint8(tvb, start + 8);

        deribit_ordersapi_format_exponent(value, mantissa, exponent);
        proto_item_append_text(item, ": %s", value);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Total Filled */
static unsigned
dissect_deribit_ordersapi_total_filled_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_total_filled_v15, &item, "Total Filled");
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_mantissa(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_exponent(tvb, pinfo, group, offset);

    if (item != NULL) {
        char value[ITEM_LABEL_LENGTH];
        int64_t mantissa = (int64_t)tvb_get_letoh64(tvb, start);
        int exponent = (int)(int8_t)tvb_get_uint8(tvb, start + 8);

        deribit_ordersapi_format_exponent(value, mantissa, exponent);
        proto_item_append_text(item, ": %s", value);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Cancel Order Reject Message */
static unsigned
dissect_deribit_ordersapi_cancel_order_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_order_id_optional(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_cancel_order_reject_reason(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_details(tvb, pinfo, tree, offset);

    return offset;
}

/* Mass Quote Response Message */
static unsigned
dissect_deribit_ordersapi_mass_quote_response(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_quote_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_mmp_group_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_receive_time(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_mass_quote_response_message_quotes_groups(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_mass_quote_response_message_bid_fills_groups(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_mass_quote_response_message_ask_fills_groups(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_mass_quote_response_message_legs_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Mass Quote Response Message Quotes Groups */
static unsigned
dissect_deribit_ordersapi_mass_quote_response_message_quotes_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_response_message_quotes_groups, &item, "Mass Quote Response Message Quotes Groups");
    }

    unsigned start = offset;

    offset = dissect_deribit_ordersapi_group_size_encoding(tvb, pinfo, group, offset);

    /* Mass Quote Response Message Quotes Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_letohs(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_deribit_ordersapi_mass_quote_response_message_quotes_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mass Quote Response Message Quotes Group */
static unsigned
dissect_deribit_ordersapi_mass_quote_response_message_quotes_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        if (deribit_ordersapi_pref_show_indexes) {
            group = proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_response_message_quotes_group, &item, "Mass Quote Response Message Quotes Group %u", index);
        } else {
            group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_response_message_quotes_group, &item, "Mass Quote Response Message Quotes Group");
        }
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_bid_order_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_ask_order_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_bid_price(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_ask_price(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_bid_qty(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_ask_qty(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_bid_filled_qty(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_ask_filled_qty(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_bid_status(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_ask_status(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_bid_reject_reason(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_ask_reject_reason(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Bid Filled Qty */
static unsigned
dissect_deribit_ordersapi_bid_filled_qty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_bid_filled_qty, &item, "Bid Filled Qty");
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_mantissa(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_exponent(tvb, pinfo, group, offset);

    if (item != NULL) {
        char value[ITEM_LABEL_LENGTH];
        int64_t mantissa = (int64_t)tvb_get_letoh64(tvb, start);
        int exponent = (int)(int8_t)tvb_get_uint8(tvb, start + 8);

        deribit_ordersapi_format_exponent(value, mantissa, exponent);
        proto_item_append_text(item, ": %s", value);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Ask Filled Qty */
static unsigned
dissect_deribit_ordersapi_ask_filled_qty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_ask_filled_qty, &item, "Ask Filled Qty");
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_mantissa(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_exponent(tvb, pinfo, group, offset);

    if (item != NULL) {
        char value[ITEM_LABEL_LENGTH];
        int64_t mantissa = (int64_t)tvb_get_letoh64(tvb, start);
        int exponent = (int)(int8_t)tvb_get_uint8(tvb, start + 8);

        deribit_ordersapi_format_exponent(value, mantissa, exponent);
        proto_item_append_text(item, ": %s", value);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mass Quote Response Message Bid Fills Groups */
static unsigned
dissect_deribit_ordersapi_mass_quote_response_message_bid_fills_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_response_message_bid_fills_groups, &item, "Mass Quote Response Message Bid Fills Groups");
    }

    unsigned start = offset;

    offset = dissect_deribit_ordersapi_group_size_encoding(tvb, pinfo, group, offset);

    /* Mass Quote Response Message Bid Fills Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_letohs(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_deribit_ordersapi_mass_quote_response_message_bid_fills_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mass Quote Response Message Bid Fills Group */
static unsigned
dissect_deribit_ordersapi_mass_quote_response_message_bid_fills_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        if (deribit_ordersapi_pref_show_indexes) {
            group = proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_response_message_bid_fills_group, &item, "Mass Quote Response Message Bid Fills Group %u", index);
        } else {
            group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_response_message_bid_fills_group, &item, "Mass Quote Response Message Bid Fills Group");
        }
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_match_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_fill_price(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_fill_qty(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mass Quote Response Message Ask Fills Groups */
static unsigned
dissect_deribit_ordersapi_mass_quote_response_message_ask_fills_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_response_message_ask_fills_groups, &item, "Mass Quote Response Message Ask Fills Groups");
    }

    unsigned start = offset;

    offset = dissect_deribit_ordersapi_group_size_encoding(tvb, pinfo, group, offset);

    /* Mass Quote Response Message Ask Fills Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_letohs(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_deribit_ordersapi_mass_quote_response_message_ask_fills_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mass Quote Response Message Ask Fills Group */
static unsigned
dissect_deribit_ordersapi_mass_quote_response_message_ask_fills_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        if (deribit_ordersapi_pref_show_indexes) {
            group = proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_response_message_ask_fills_group, &item, "Mass Quote Response Message Ask Fills Group %u", index);
        } else {
            group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_response_message_ask_fills_group, &item, "Mass Quote Response Message Ask Fills Group");
        }
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_match_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_fill_price(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_fill_qty(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mass Quote Response Message Legs Groups */
static unsigned
dissect_deribit_ordersapi_mass_quote_response_message_legs_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_response_message_legs_groups, &item, "Mass Quote Response Message Legs Groups");
    }

    unsigned start = offset;

    offset = dissect_deribit_ordersapi_group_size_encoding(tvb, pinfo, group, offset);

    /* Mass Quote Response Message Legs Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_letohs(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_deribit_ordersapi_mass_quote_response_message_legs_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mass Quote Response Message Legs Group */
static unsigned
dissect_deribit_ordersapi_mass_quote_response_message_legs_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        if (deribit_ordersapi_pref_show_indexes) {
            group = proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_response_message_legs_group, &item, "Mass Quote Response Message Legs Group %u", index);
        } else {
            group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_response_message_legs_group, &item, "Mass Quote Response Message Legs Group");
        }
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_match_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_fill_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_fill_price(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_fill_qty(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_leg_side(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mass Quote Reject Message */
static unsigned
dissect_deribit_ordersapi_mass_quote_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_quote_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_mmp_group_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_mass_quote_reject_reason(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_details(tvb, pinfo, tree, offset);

    return offset;
}

/* Mass Cancel Response Message */
static unsigned
dissect_deribit_ordersapi_mass_cancel_response(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_receive_time(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_total_order_count(tvb, pinfo, tree, offset);

    return offset;
}

/* Mass Cancel Reject Message */
static unsigned
dissect_deribit_ordersapi_mass_cancel_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_mass_cancel_reject_reason(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_details(tvb, pinfo, tree, offset);

    return offset;
}

/* Get Mass Quote Mmp Status Response Message */
static unsigned
dissect_deribit_ordersapi_get_mass_quote_mmp_status_response(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_mmp_group_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_frozen_until_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Get Mass Quote Mmp Status Reject Message */
static unsigned
dissect_deribit_ordersapi_get_mass_quote_mmp_status_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_mmp_status_reject_reason(tvb, pinfo, tree, offset);

    return offset;
}

/* Get Orders Mmp Status Response Message */
static unsigned
dissect_deribit_ordersapi_get_orders_mmp_status_response(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_currency_pair_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_frozen_until_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Get Orders Mmp Status Reject Message */
static unsigned
dissect_deribit_ordersapi_get_orders_mmp_status_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_mmp_status_reject_reason(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Filled Message */
static unsigned
dissect_deribit_ordersapi_order_filled(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_order_filled_message_fills_groups(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_order_filled_message_legs_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Filled Message Fills Groups */
static unsigned
dissect_deribit_ordersapi_order_filled_message_fills_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_order_filled_message_fills_groups, &item, "Order Filled Message Fills Groups");
    }

    unsigned start = offset;

    offset = dissect_deribit_ordersapi_group_size_encoding(tvb, pinfo, group, offset);

    /* Order Filled Message Fills Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_letohs(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_deribit_ordersapi_order_filled_message_fills_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Order Filled Message Fills Group */
static unsigned
dissect_deribit_ordersapi_order_filled_message_fills_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        if (deribit_ordersapi_pref_show_indexes) {
            group = proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_deribit_ordersapi_order_filled_message_fills_group, &item, "Order Filled Message Fills Group %u", index);
        } else {
            group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_order_filled_message_fills_group, &item, "Order Filled Message Fills Group");
        }
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_client_order_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_order_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_match_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_price(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_fill_qty(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_total_filled(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_side(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_flags_fill_flags(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Order Filled Message Legs Groups */
static unsigned
dissect_deribit_ordersapi_order_filled_message_legs_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_order_filled_message_legs_groups, &item, "Order Filled Message Legs Groups");
    }

    unsigned start = offset;

    offset = dissect_deribit_ordersapi_group_size_encoding(tvb, pinfo, group, offset);

    /* Order Filled Message Legs Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_letohs(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_deribit_ordersapi_order_filled_message_legs_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Order Filled Message Legs Group */
static unsigned
dissect_deribit_ordersapi_order_filled_message_legs_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        if (deribit_ordersapi_pref_show_indexes) {
            group = proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_deribit_ordersapi_order_filled_message_legs_group, &item, "Order Filled Message Legs Group %u", index);
        } else {
            group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_order_filled_message_legs_group, &item, "Order Filled Message Legs Group");
        }
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_match_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_fill_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_price(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_fill_qty(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_leg_side(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Orders Canceled Message */
static unsigned
dissect_deribit_ordersapi_orders_canceled(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_flags_multi_part_event_flags(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_orders_canceled_message_orders_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Orders Canceled Message Orders Groups */
static unsigned
dissect_deribit_ordersapi_orders_canceled_message_orders_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_orders_canceled_message_orders_groups, &item, "Orders Canceled Message Orders Groups");
    }

    unsigned start = offset;

    offset = dissect_deribit_ordersapi_group_size_encoding(tvb, pinfo, group, offset);

    /* Orders Canceled Message Orders Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_letohs(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_deribit_ordersapi_orders_canceled_message_orders_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Orders Canceled Message Orders Group */
static unsigned
dissect_deribit_ordersapi_orders_canceled_message_orders_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        if (deribit_ordersapi_pref_show_indexes) {
            group = proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_deribit_ordersapi_orders_canceled_message_orders_group, &item, "Orders Canceled Message Orders Group %u", index);
        } else {
            group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_orders_canceled_message_orders_group, &item, "Orders Canceled Message Orders Group");
        }
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_client_order_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_order_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_total_filled(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_cancel_reason(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_flags_cancel_flags(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Order Placed Message */
static unsigned
dissect_deribit_ordersapi_order_placed(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_price(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_quantity(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_total_filled(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_visible_qty(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_status(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_cancel_reason(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_padding_3(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_order_placed_message_fills_groups(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_order_placed_message_legs_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Placed Message Fills Groups */
static unsigned
dissect_deribit_ordersapi_order_placed_message_fills_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_order_placed_message_fills_groups, &item, "Order Placed Message Fills Groups");
    }

    unsigned start = offset;

    offset = dissect_deribit_ordersapi_group_size_encoding(tvb, pinfo, group, offset);

    /* Order Placed Message Fills Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_letohs(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_deribit_ordersapi_order_placed_message_fills_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Order Placed Message Fills Group */
static unsigned
dissect_deribit_ordersapi_order_placed_message_fills_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        if (deribit_ordersapi_pref_show_indexes) {
            group = proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_deribit_ordersapi_order_placed_message_fills_group, &item, "Order Placed Message Fills Group %u", index);
        } else {
            group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_order_placed_message_fills_group, &item, "Order Placed Message Fills Group");
        }
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_match_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_fill_price(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_fill_qty(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Order Placed Message Legs Groups */
static unsigned
dissect_deribit_ordersapi_order_placed_message_legs_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_order_placed_message_legs_groups, &item, "Order Placed Message Legs Groups");
    }

    unsigned start = offset;

    offset = dissect_deribit_ordersapi_group_size_encoding(tvb, pinfo, group, offset);

    /* Order Placed Message Legs Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_letohs(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_deribit_ordersapi_order_placed_message_legs_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Order Placed Message Legs Group */
static unsigned
dissect_deribit_ordersapi_order_placed_message_legs_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        if (deribit_ordersapi_pref_show_indexes) {
            group = proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_deribit_ordersapi_order_placed_message_legs_group, &item, "Order Placed Message Legs Group %u", index);
        } else {
            group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_order_placed_message_legs_group, &item, "Order Placed Message Legs Group");
        }
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_match_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_fill_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_fill_price(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_fill_qty(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_leg_side(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mass Quote Orders Placed Message */
static unsigned
dissect_deribit_ordersapi_mass_quote_orders_placed(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_mmp_group_id(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_mass_quote_orders_placed_message_orders_groups(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_mass_quote_orders_placed_message_fills_groups(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_mass_quote_orders_placed_message_legs_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Mass Quote Orders Placed Message Orders Groups */
static unsigned
dissect_deribit_ordersapi_mass_quote_orders_placed_message_orders_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_orders_placed_message_orders_groups, &item, "Mass Quote Orders Placed Message Orders Groups");
    }

    unsigned start = offset;

    offset = dissect_deribit_ordersapi_group_size_encoding(tvb, pinfo, group, offset);

    /* Mass Quote Orders Placed Message Orders Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_letohs(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_deribit_ordersapi_mass_quote_orders_placed_message_orders_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mass Quote Orders Placed Message Orders Group */
static unsigned
dissect_deribit_ordersapi_mass_quote_orders_placed_message_orders_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        if (deribit_ordersapi_pref_show_indexes) {
            group = proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_orders_placed_message_orders_group, &item, "Mass Quote Orders Placed Message Orders Group %u", index);
        } else {
            group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_orders_placed_message_orders_group, &item, "Mass Quote Orders Placed Message Orders Group");
        }
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_client_order_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_order_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_price(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_quantity(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_total_filled(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_visible_qty(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_side(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_status(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_cancel_reason(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mass Quote Orders Placed Message Fills Groups */
static unsigned
dissect_deribit_ordersapi_mass_quote_orders_placed_message_fills_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_orders_placed_message_fills_groups, &item, "Mass Quote Orders Placed Message Fills Groups");
    }

    unsigned start = offset;

    offset = dissect_deribit_ordersapi_group_size_encoding(tvb, pinfo, group, offset);

    /* Mass Quote Orders Placed Message Fills Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_letohs(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_deribit_ordersapi_mass_quote_orders_placed_message_fills_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mass Quote Orders Placed Message Fills Group */
static unsigned
dissect_deribit_ordersapi_mass_quote_orders_placed_message_fills_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        if (deribit_ordersapi_pref_show_indexes) {
            group = proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_orders_placed_message_fills_group, &item, "Mass Quote Orders Placed Message Fills Group %u", index);
        } else {
            group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_orders_placed_message_fills_group, &item, "Mass Quote Orders Placed Message Fills Group");
        }
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_match_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_order_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_fill_price(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_fill_qty(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mass Quote Orders Placed Message Legs Groups */
static unsigned
dissect_deribit_ordersapi_mass_quote_orders_placed_message_legs_groups(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_orders_placed_message_legs_groups, &item, "Mass Quote Orders Placed Message Legs Groups");
    }

    unsigned start = offset;

    offset = dissect_deribit_ordersapi_group_size_encoding(tvb, pinfo, group, offset);

    /* Mass Quote Orders Placed Message Legs Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_letohs(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_deribit_ordersapi_mass_quote_orders_placed_message_legs_group(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mass Quote Orders Placed Message Legs Group */
static unsigned
dissect_deribit_ordersapi_mass_quote_orders_placed_message_legs_group(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        if (deribit_ordersapi_pref_show_indexes) {
            group = proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_orders_placed_message_legs_group, &item, "Mass Quote Orders Placed Message Legs Group %u", index);
        } else {
            group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_orders_placed_message_legs_group, &item, "Mass Quote Orders Placed Message Legs Group");
        }
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_match_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_fill_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_fill_price(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_fill_qty(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_leg_side(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mass Quote Mmp Triggered Message */
static unsigned
dissect_deribit_ordersapi_mass_quote_mmp_triggered(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_mmp_group_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_frozen_until(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_quantity_level(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_vega_level(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_delta_level(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_trigger(tvb, pinfo, tree, offset);

    return offset;
}

/* Orders Mmp Triggered Message */
static unsigned
dissect_deribit_ordersapi_orders_mmp_triggered(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_currency_pair_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_frozen_until(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_quantity_level(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_vega_level(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_delta_level(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_trigger(tvb, pinfo, tree, offset);

    return offset;
}

/* Mass Quote Mmp Unfrozen Message */
static unsigned
dissect_deribit_ordersapi_mass_quote_mmp_unfrozen(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_mmp_group_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id_optional(tvb, pinfo, tree, offset);

    return offset;
}

/* Orders Mmp Unfrozen Message */
static unsigned
dissect_deribit_ordersapi_orders_mmp_unfrozen(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_currency_pair_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id_optional(tvb, pinfo, tree, offset);

    return offset;
}

/* Position Moved Message */
static unsigned
dissect_deribit_ordersapi_position_moved(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_match_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_price(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_quantity(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_side(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_role(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_position_move_reason(tvb, pinfo, tree, offset);

    return offset;
}

/* Logon Message V14 */
static unsigned
dissect_deribit_ordersapi_logon_v14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_client_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_secret(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_reset_seq_num(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_schema_version(tvb, pinfo, tree, offset);

    return offset;
}

/* New Order Response Message V14 */
static unsigned
dissect_deribit_ordersapi_new_order_response_v14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_price(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_quantity(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_total_filled(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_visible_qty(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_receive_time(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_side(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_status(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_cancel_reason(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_new_order_response_message_fills_groups(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_new_order_response_message_legs_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Cancel Order Response Message V14 */
static unsigned
dissect_deribit_ordersapi_cancel_order_response_v14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_receive_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Filled Message V14 */
static unsigned
dissect_deribit_ordersapi_order_filled_v14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_order_filled_message_fills_groups_v14(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_order_filled_message_legs_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Filled Message Fills Groups */
static unsigned
dissect_deribit_ordersapi_order_filled_message_fills_groups_v14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_order_filled_message_fills_groups_v14, &item, "Order Filled Message Fills Groups");
    }

    unsigned start = offset;

    offset = dissect_deribit_ordersapi_group_size_encoding(tvb, pinfo, group, offset);

    /* Order Filled Message Fills Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_letohs(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_deribit_ordersapi_order_filled_message_fills_group_v14(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Order Filled Message Fills Group */
static unsigned
dissect_deribit_ordersapi_order_filled_message_fills_group_v14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        if (deribit_ordersapi_pref_show_indexes) {
            group = proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_deribit_ordersapi_order_filled_message_fills_group_v14, &item, "Order Filled Message Fills Group %u", index);
        } else {
            group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_order_filled_message_fills_group_v14, &item, "Order Filled Message Fills Group");
        }
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_client_order_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_order_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_match_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_price(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_fill_qty(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_total_filled(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_side(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_flags_fill_flags_v14(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Logon Message V13 */
static unsigned
dissect_deribit_ordersapi_logon_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_client_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_secret(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_reset_seq_num(tvb, pinfo, tree, offset);

    return offset;
}

/* Logon Conf Message V13 */
static unsigned
dissect_deribit_ordersapi_logon_conf_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_heartbeat_interval_seconds(tvb, pinfo, tree, offset);

    return offset;
}

/* New Order Response Message V13 */
static unsigned
dissect_deribit_ordersapi_new_order_response_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_price(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_quantity(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_total_filled(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_visible_qty(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_receive_time(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_side(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_status(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_cancel_reason(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_new_order_response_message_fills_groups(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_new_order_response_message_legs_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Cancel Order Response Message V13 */
static unsigned
dissect_deribit_ordersapi_cancel_order_response_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_receive_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Filled Message V13 */
static unsigned
dissect_deribit_ordersapi_order_filled_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_order_filled_message_fills_groups_v14(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_order_filled_message_legs_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Logon Message V10 */
static unsigned
dissect_deribit_ordersapi_logon_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_client_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_secret(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_reset_seq_num(tvb, pinfo, tree, offset);

    return offset;
}

/* Logon Conf Message V10 */
static unsigned
dissect_deribit_ordersapi_logon_conf_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_heartbeat_interval_seconds(tvb, pinfo, tree, offset);

    return offset;
}

/* New Order Request Message V10 */
static unsigned
dissect_deribit_ordersapi_new_order_request_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_price(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_quantity(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_show_qty(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_self_match_prevention_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_side(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_time_in_force(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_flags_order_flags_v10(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_self_trading_mode(tvb, pinfo, tree, offset);

    return offset;
}

/* Mass Quote Request Message V10 */
static unsigned
dissect_deribit_ordersapi_mass_quote_request_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_quote_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_mmp_group_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_self_match_prevention_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_flags_mass_quote_flags(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_mass_quote_request_message_quotes_groups_v10(tvb, pinfo, tree, offset);

    return offset;
}

/* Mass Quote Request Message Quotes Groups */
static unsigned
dissect_deribit_ordersapi_mass_quote_request_message_quotes_groups_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_request_message_quotes_groups_v10, &item, "Mass Quote Request Message Quotes Groups");
    }

    unsigned start = offset;

    offset = dissect_deribit_ordersapi_group_size_encoding(tvb, pinfo, group, offset);

    /* Mass Quote Request Message Quotes Group: Num In Group entries */
    uint32_t num_in_group = tvb_get_letohs(tvb, start + 2);

    for (uint32_t index = 0; index < num_in_group; index++) {
        offset = dissect_deribit_ordersapi_mass_quote_request_message_quotes_group_v10(tvb, pinfo, group, offset, index + 1);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Mass Quote Request Message Quotes Group */
static unsigned
dissect_deribit_ordersapi_mass_quote_request_message_quotes_group_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t index)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (deribit_ordersapi_show_structs) {
        if (deribit_ordersapi_pref_show_indexes) {
            group = proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_request_message_quotes_group_v10, &item, "Mass Quote Request Message Quotes Group %u", index);
        } else {
            group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_deribit_ordersapi_mass_quote_request_message_quotes_group_v10, &item, "Mass Quote Request Message Quotes Group");
        }
    }

    unsigned start = offset;

    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_bid_price_optional(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_ask_price_optional(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_bid_qty(tvb, pinfo, group, offset);
    offset = dissect_deribit_ordersapi_ask_qty(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_bid_flags_v10(tvb, pinfo, group, offset);
    offset = parse_deribit_ordersapi_ask_flags_v10(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* New Order Response Message V10 */
static unsigned
dissect_deribit_ordersapi_new_order_response_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_price(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_quantity(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_total_filled(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_visible_qty(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_receive_time(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_side(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_status(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_cancel_reason(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_new_order_response_message_fills_groups(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_new_order_response_message_legs_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Cancel Order Response Message V10 */
static unsigned
dissect_deribit_ordersapi_cancel_order_response_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_receive_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Filled Message V10 */
static unsigned
dissect_deribit_ordersapi_order_filled_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_order_filled_message_fills_groups_v14(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_order_filled_message_legs_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Placed Message V10 */
static unsigned
dissect_deribit_ordersapi_order_placed_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_price(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_quantity(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_total_filled(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_visible_qty(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_status(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_cancel_reason(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_order_placed_message_fills_groups(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_order_placed_message_legs_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Logon Message V01 */
static unsigned
dissect_deribit_ordersapi_logon_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_client_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_secret(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_reset_seq_num(tvb, pinfo, tree, offset);

    return offset;
}

/* Logon Conf Message V01 */
static unsigned
dissect_deribit_ordersapi_logon_conf_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_heartbeat_interval_seconds(tvb, pinfo, tree, offset);

    return offset;
}

/* New Order Request Message V01 */
static unsigned
dissect_deribit_ordersapi_new_order_request_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_price(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_quantity(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_show_qty(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_self_match_prevention_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_side(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_time_in_force(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_flags_order_flags_v10(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_self_trading_mode(tvb, pinfo, tree, offset);

    return offset;
}

/* Mass Quote Request Message V01 */
static unsigned
dissect_deribit_ordersapi_mass_quote_request_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_quote_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_mmp_group_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_self_match_prevention_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_flags_mass_quote_flags(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_mass_quote_request_message_quotes_groups_v10(tvb, pinfo, tree, offset);

    return offset;
}

/* New Order Response Message V01 */
static unsigned
dissect_deribit_ordersapi_new_order_response_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_price(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_quantity(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_total_filled(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_visible_qty(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_receive_time(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_side(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_status(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_cancel_reason(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_new_order_response_message_fills_groups(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_new_order_response_message_legs_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Cancel Order Response Message V01 */
static unsigned
dissect_deribit_ordersapi_cancel_order_response_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_receive_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Filled Message V01 */
static unsigned
dissect_deribit_ordersapi_order_filled_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_order_filled_message_fills_groups_v14(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_order_filled_message_legs_groups(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Placed Message V01 */
static unsigned
dissect_deribit_ordersapi_order_placed_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_deribit_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_price(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_quantity(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_total_filled(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_visible_qty(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_status(tvb, pinfo, tree, offset);
    offset = parse_deribit_ordersapi_cancel_reason(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_order_placed_message_fills_groups(tvb, pinfo, tree, offset);
    offset = dissect_deribit_ordersapi_order_placed_message_legs_groups(tvb, pinfo, tree, offset);

    return offset;
}

/*
 * Deribit OrdersApi Parse Trees, a dispatch per distinct branch definition
 */

static const value_string deribit_ordersapi_messages[] = {
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGON, "Logon Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGON_CONF, "Logon Conf Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGOUT, "Logout Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGGED_OUT, "Logged Out Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_HEARTBEAT, "Heartbeat Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_TEST_REQUEST, "Test Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_RESEND_REQUEST, "Resend Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GAP_FILL, "Gap Fill Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_REJECT, "Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_REQUEST, "New Order Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_REQUEST, "Amend Order Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REQUEST, "Cancel Order Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_BY_ID_REQUEST, "Cancel Order By Id Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_REQUEST, "Mass Quote Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_REQUEST, "Mass Cancel Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_CANCEL_REQUEST, "Mass Quote Cancel Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_REQUEST, "Get Mass Quote Mmp Status Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_REQUEST, "Get Orders Mmp Status Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_RESPONSE, "New Order Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_REJECT, "New Order Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_RESPONSE, "Amend Order Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_REJECT, "Amend Order Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_RESPONSE, "Cancel Order Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT, "Cancel Order Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_RESPONSE, "Mass Quote Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_REJECT, "Mass Quote Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_RESPONSE, "Mass Cancel Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_REJECT, "Mass Cancel Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_RESPONSE, "Get Mass Quote Mmp Status Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_REJECT, "Get Mass Quote Mmp Status Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_RESPONSE, "Get Orders Mmp Status Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_REJECT, "Get Orders Mmp Status Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED, "Order Filled Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_CANCELED, "Orders Canceled Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDER_PLACED, "Order Placed Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_ORDERS_PLACED, "Mass Quote Orders Placed Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_MMP_TRIGGERED, "Mass Quote Mmp Triggered Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_MMP_TRIGGERED, "Orders Mmp Triggered Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_MMP_UNFROZEN, "Mass Quote Mmp Unfrozen Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_MMP_UNFROZEN, "Orders Mmp Unfrozen Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_POSITION_MOVED, "Position Moved Message" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_deribit_ordersapi_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGON:
        return dissect_deribit_ordersapi_logon(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGON_CONF:
        return dissect_deribit_ordersapi_logon_conf(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGOUT:
        return dissect_deribit_ordersapi_logout(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGGED_OUT:
        return dissect_deribit_ordersapi_logged_out(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_HEARTBEAT:
        return dissect_deribit_ordersapi_heartbeat(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_TEST_REQUEST:
        return dissect_deribit_ordersapi_test_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_RESEND_REQUEST:
        return dissect_deribit_ordersapi_resend_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GAP_FILL:
        return dissect_deribit_ordersapi_gap_fill(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_REJECT:
        return dissect_deribit_ordersapi_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_REQUEST:
        return dissect_deribit_ordersapi_new_order_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_REQUEST:
        return dissect_deribit_ordersapi_amend_order_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REQUEST:
        return dissect_deribit_ordersapi_cancel_order_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_BY_ID_REQUEST:
        return dissect_deribit_ordersapi_cancel_order_by_id_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_REQUEST:
        return dissect_deribit_ordersapi_mass_quote_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_REQUEST:
        return dissect_deribit_ordersapi_mass_cancel_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_CANCEL_REQUEST:
        return dissect_deribit_ordersapi_mass_quote_cancel_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_REQUEST:
        return dissect_deribit_ordersapi_get_mass_quote_mmp_status_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_REQUEST:
        return dissect_deribit_ordersapi_get_orders_mmp_status_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_RESPONSE:
        return dissect_deribit_ordersapi_new_order_response(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_REJECT:
        return dissect_deribit_ordersapi_new_order_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_RESPONSE:
        return dissect_deribit_ordersapi_amend_order_response(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_REJECT:
        return dissect_deribit_ordersapi_amend_order_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_RESPONSE:
        return dissect_deribit_ordersapi_cancel_order_response(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT:
        return dissect_deribit_ordersapi_cancel_order_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_RESPONSE:
        return dissect_deribit_ordersapi_mass_quote_response(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_REJECT:
        return dissect_deribit_ordersapi_mass_quote_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_RESPONSE:
        return dissect_deribit_ordersapi_mass_cancel_response(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_REJECT:
        return dissect_deribit_ordersapi_mass_cancel_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_RESPONSE:
        return dissect_deribit_ordersapi_get_mass_quote_mmp_status_response(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_REJECT:
        return dissect_deribit_ordersapi_get_mass_quote_mmp_status_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_RESPONSE:
        return dissect_deribit_ordersapi_get_orders_mmp_status_response(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_REJECT:
        return dissect_deribit_ordersapi_get_orders_mmp_status_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED:
        return dissect_deribit_ordersapi_order_filled(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_CANCELED:
        return dissect_deribit_ordersapi_orders_canceled(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDER_PLACED:
        return dissect_deribit_ordersapi_order_placed(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_ORDERS_PLACED:
        return dissect_deribit_ordersapi_mass_quote_orders_placed(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_MMP_TRIGGERED:
        return dissect_deribit_ordersapi_mass_quote_mmp_triggered(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_MMP_TRIGGERED:
        return dissect_deribit_ordersapi_orders_mmp_triggered(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_MMP_UNFROZEN:
        return dissect_deribit_ordersapi_mass_quote_mmp_unfrozen(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_MMP_UNFROZEN:
        return dissect_deribit_ordersapi_orders_mmp_unfrozen(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_POSITION_MOVED:
        return dissect_deribit_ordersapi_position_moved(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string deribit_ordersapi_messages_v14[] = {
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGON, "Logon Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGON_CONF, "Logon Conf Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGOUT, "Logout Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGGED_OUT, "Logged Out Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_HEARTBEAT, "Heartbeat Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_TEST_REQUEST, "Test Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_RESEND_REQUEST, "Resend Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GAP_FILL, "Gap Fill Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_REJECT, "Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_REQUEST, "New Order Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_REQUEST, "Amend Order Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REQUEST, "Cancel Order Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_BY_ID_REQUEST, "Cancel Order By Id Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_REQUEST, "Mass Quote Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_REQUEST, "Mass Cancel Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_CANCEL_REQUEST, "Mass Quote Cancel Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_REQUEST, "Get Mass Quote Mmp Status Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_REQUEST, "Get Orders Mmp Status Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_RESPONSE, "New Order Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_REJECT, "New Order Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_RESPONSE, "Amend Order Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_REJECT, "Amend Order Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_RESPONSE, "Cancel Order Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT, "Cancel Order Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_RESPONSE, "Mass Quote Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_REJECT, "Mass Quote Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_RESPONSE, "Mass Cancel Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_REJECT, "Mass Cancel Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_RESPONSE, "Get Mass Quote Mmp Status Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_REJECT, "Get Mass Quote Mmp Status Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_RESPONSE, "Get Orders Mmp Status Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_REJECT, "Get Orders Mmp Status Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED, "Order Filled Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_CANCELED, "Orders Canceled Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDER_PLACED, "Order Placed Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_ORDERS_PLACED, "Mass Quote Orders Placed Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_MMP_TRIGGERED, "Mass Quote Mmp Triggered Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_MMP_TRIGGERED, "Orders Mmp Triggered Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_MMP_UNFROZEN, "Mass Quote Mmp Unfrozen Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_MMP_UNFROZEN, "Orders Mmp Unfrozen Message" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_deribit_ordersapi_payload_v14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGON:
        return dissect_deribit_ordersapi_logon_v14(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGON_CONF:
        return dissect_deribit_ordersapi_logon_conf(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGOUT:
        return dissect_deribit_ordersapi_logout(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGGED_OUT:
        return dissect_deribit_ordersapi_logged_out(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_HEARTBEAT:
        return dissect_deribit_ordersapi_heartbeat(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_TEST_REQUEST:
        return dissect_deribit_ordersapi_test_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_RESEND_REQUEST:
        return dissect_deribit_ordersapi_resend_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GAP_FILL:
        return dissect_deribit_ordersapi_gap_fill(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_REJECT:
        return dissect_deribit_ordersapi_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_REQUEST:
        return dissect_deribit_ordersapi_new_order_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_REQUEST:
        return dissect_deribit_ordersapi_amend_order_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REQUEST:
        return dissect_deribit_ordersapi_cancel_order_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_BY_ID_REQUEST:
        return dissect_deribit_ordersapi_cancel_order_by_id_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_REQUEST:
        return dissect_deribit_ordersapi_mass_quote_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_REQUEST:
        return dissect_deribit_ordersapi_mass_cancel_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_CANCEL_REQUEST:
        return dissect_deribit_ordersapi_mass_quote_cancel_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_REQUEST:
        return dissect_deribit_ordersapi_get_mass_quote_mmp_status_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_REQUEST:
        return dissect_deribit_ordersapi_get_orders_mmp_status_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_RESPONSE:
        return dissect_deribit_ordersapi_new_order_response_v14(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_REJECT:
        return dissect_deribit_ordersapi_new_order_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_RESPONSE:
        return dissect_deribit_ordersapi_amend_order_response(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_REJECT:
        return dissect_deribit_ordersapi_amend_order_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_RESPONSE:
        return dissect_deribit_ordersapi_cancel_order_response_v14(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT:
        return dissect_deribit_ordersapi_cancel_order_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_RESPONSE:
        return dissect_deribit_ordersapi_mass_quote_response(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_REJECT:
        return dissect_deribit_ordersapi_mass_quote_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_RESPONSE:
        return dissect_deribit_ordersapi_mass_cancel_response(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_REJECT:
        return dissect_deribit_ordersapi_mass_cancel_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_RESPONSE:
        return dissect_deribit_ordersapi_get_mass_quote_mmp_status_response(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_REJECT:
        return dissect_deribit_ordersapi_get_mass_quote_mmp_status_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_RESPONSE:
        return dissect_deribit_ordersapi_get_orders_mmp_status_response(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_REJECT:
        return dissect_deribit_ordersapi_get_orders_mmp_status_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED:
        return dissect_deribit_ordersapi_order_filled_v14(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_CANCELED:
        return dissect_deribit_ordersapi_orders_canceled(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDER_PLACED:
        return dissect_deribit_ordersapi_order_placed(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_ORDERS_PLACED:
        return dissect_deribit_ordersapi_mass_quote_orders_placed(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_MMP_TRIGGERED:
        return dissect_deribit_ordersapi_mass_quote_mmp_triggered(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_MMP_TRIGGERED:
        return dissect_deribit_ordersapi_orders_mmp_triggered(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_MMP_UNFROZEN:
        return dissect_deribit_ordersapi_mass_quote_mmp_unfrozen(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_MMP_UNFROZEN:
        return dissect_deribit_ordersapi_orders_mmp_unfrozen(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string deribit_ordersapi_messages_v13[] = {
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGON, "Logon Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGON_CONF, "Logon Conf Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGOUT, "Logout Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGGED_OUT, "Logged Out Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_HEARTBEAT, "Heartbeat Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_TEST_REQUEST, "Test Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_RESEND_REQUEST, "Resend Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GAP_FILL, "Gap Fill Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_REJECT, "Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_REQUEST, "New Order Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_REQUEST, "Amend Order Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REQUEST, "Cancel Order Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_BY_ID_REQUEST, "Cancel Order By Id Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_REQUEST, "Mass Quote Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_REQUEST, "Mass Cancel Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_CANCEL_REQUEST, "Mass Quote Cancel Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_REQUEST, "Get Mass Quote Mmp Status Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_REQUEST, "Get Orders Mmp Status Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_RESPONSE, "New Order Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_REJECT, "New Order Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_RESPONSE, "Amend Order Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_REJECT, "Amend Order Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_RESPONSE, "Cancel Order Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT, "Cancel Order Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_RESPONSE, "Mass Quote Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_REJECT, "Mass Quote Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_RESPONSE, "Mass Cancel Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_REJECT, "Mass Cancel Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_RESPONSE, "Get Mass Quote Mmp Status Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_REJECT, "Get Mass Quote Mmp Status Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_RESPONSE, "Get Orders Mmp Status Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_REJECT, "Get Orders Mmp Status Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED, "Order Filled Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_CANCELED, "Orders Canceled Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDER_PLACED, "Order Placed Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_ORDERS_PLACED, "Mass Quote Orders Placed Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_MMP_TRIGGERED, "Mass Quote Mmp Triggered Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_MMP_TRIGGERED, "Orders Mmp Triggered Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_MMP_UNFROZEN, "Mass Quote Mmp Unfrozen Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_MMP_UNFROZEN, "Orders Mmp Unfrozen Message" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_deribit_ordersapi_payload_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGON:
        return dissect_deribit_ordersapi_logon_v13(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGON_CONF:
        return dissect_deribit_ordersapi_logon_conf_v13(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGOUT:
        return dissect_deribit_ordersapi_logout(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGGED_OUT:
        return dissect_deribit_ordersapi_logged_out(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_HEARTBEAT:
        return dissect_deribit_ordersapi_heartbeat(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_TEST_REQUEST:
        return dissect_deribit_ordersapi_test_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_RESEND_REQUEST:
        return dissect_deribit_ordersapi_resend_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GAP_FILL:
        return dissect_deribit_ordersapi_gap_fill(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_REJECT:
        return dissect_deribit_ordersapi_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_REQUEST:
        return dissect_deribit_ordersapi_new_order_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_REQUEST:
        return dissect_deribit_ordersapi_amend_order_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REQUEST:
        return dissect_deribit_ordersapi_cancel_order_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_BY_ID_REQUEST:
        return dissect_deribit_ordersapi_cancel_order_by_id_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_REQUEST:
        return dissect_deribit_ordersapi_mass_quote_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_REQUEST:
        return dissect_deribit_ordersapi_mass_cancel_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_CANCEL_REQUEST:
        return dissect_deribit_ordersapi_mass_quote_cancel_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_REQUEST:
        return dissect_deribit_ordersapi_get_mass_quote_mmp_status_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_REQUEST:
        return dissect_deribit_ordersapi_get_orders_mmp_status_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_RESPONSE:
        return dissect_deribit_ordersapi_new_order_response_v13(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_REJECT:
        return dissect_deribit_ordersapi_new_order_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_RESPONSE:
        return dissect_deribit_ordersapi_amend_order_response(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_REJECT:
        return dissect_deribit_ordersapi_amend_order_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_RESPONSE:
        return dissect_deribit_ordersapi_cancel_order_response_v13(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT:
        return dissect_deribit_ordersapi_cancel_order_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_RESPONSE:
        return dissect_deribit_ordersapi_mass_quote_response(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_REJECT:
        return dissect_deribit_ordersapi_mass_quote_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_RESPONSE:
        return dissect_deribit_ordersapi_mass_cancel_response(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_REJECT:
        return dissect_deribit_ordersapi_mass_cancel_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_RESPONSE:
        return dissect_deribit_ordersapi_get_mass_quote_mmp_status_response(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_REJECT:
        return dissect_deribit_ordersapi_get_mass_quote_mmp_status_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_RESPONSE:
        return dissect_deribit_ordersapi_get_orders_mmp_status_response(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_REJECT:
        return dissect_deribit_ordersapi_get_orders_mmp_status_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED:
        return dissect_deribit_ordersapi_order_filled_v13(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_CANCELED:
        return dissect_deribit_ordersapi_orders_canceled(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDER_PLACED:
        return dissect_deribit_ordersapi_order_placed(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_ORDERS_PLACED:
        return dissect_deribit_ordersapi_mass_quote_orders_placed(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_MMP_TRIGGERED:
        return dissect_deribit_ordersapi_mass_quote_mmp_triggered(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_MMP_TRIGGERED:
        return dissect_deribit_ordersapi_orders_mmp_triggered(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_MMP_UNFROZEN:
        return dissect_deribit_ordersapi_mass_quote_mmp_unfrozen(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_MMP_UNFROZEN:
        return dissect_deribit_ordersapi_orders_mmp_unfrozen(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string deribit_ordersapi_messages_v10[] = {
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGON, "Logon Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGON_CONF, "Logon Conf Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGOUT, "Logout Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGGED_OUT, "Logged Out Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_HEARTBEAT, "Heartbeat Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_TEST_REQUEST, "Test Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_RESEND_REQUEST, "Resend Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GAP_FILL, "Gap Fill Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_REJECT, "Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_REQUEST, "New Order Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_REQUEST, "Amend Order Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REQUEST, "Cancel Order Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_REQUEST, "Mass Quote Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_REQUEST, "Mass Cancel Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_CANCEL_REQUEST, "Mass Quote Cancel Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_RESPONSE, "New Order Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_REJECT, "New Order Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_RESPONSE, "Amend Order Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_REJECT, "Amend Order Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_RESPONSE, "Cancel Order Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT, "Cancel Order Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_RESPONSE, "Mass Quote Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_REJECT, "Mass Quote Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_RESPONSE, "Mass Cancel Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_REJECT, "Mass Cancel Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED, "Order Filled Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_CANCELED, "Orders Canceled Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDER_PLACED, "Order Placed Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_ORDERS_PLACED, "Mass Quote Orders Placed Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_MMP_TRIGGERED, "Mass Quote Mmp Triggered Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_MMP_TRIGGERED, "Orders Mmp Triggered Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_MMP_UNFROZEN, "Mass Quote Mmp Unfrozen Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_MMP_UNFROZEN, "Orders Mmp Unfrozen Message" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_deribit_ordersapi_payload_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGON:
        return dissect_deribit_ordersapi_logon_v10(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGON_CONF:
        return dissect_deribit_ordersapi_logon_conf_v10(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGOUT:
        return dissect_deribit_ordersapi_logout(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGGED_OUT:
        return dissect_deribit_ordersapi_logged_out(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_HEARTBEAT:
        return dissect_deribit_ordersapi_heartbeat(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_TEST_REQUEST:
        return dissect_deribit_ordersapi_test_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_RESEND_REQUEST:
        return dissect_deribit_ordersapi_resend_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GAP_FILL:
        return dissect_deribit_ordersapi_gap_fill(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_REJECT:
        return dissect_deribit_ordersapi_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_REQUEST:
        return dissect_deribit_ordersapi_new_order_request_v10(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_REQUEST:
        return dissect_deribit_ordersapi_amend_order_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REQUEST:
        return dissect_deribit_ordersapi_cancel_order_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_REQUEST:
        return dissect_deribit_ordersapi_mass_quote_request_v10(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_REQUEST:
        return dissect_deribit_ordersapi_mass_cancel_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_CANCEL_REQUEST:
        return dissect_deribit_ordersapi_mass_quote_cancel_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_RESPONSE:
        return dissect_deribit_ordersapi_new_order_response_v10(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_REJECT:
        return dissect_deribit_ordersapi_new_order_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_RESPONSE:
        return dissect_deribit_ordersapi_amend_order_response(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_REJECT:
        return dissect_deribit_ordersapi_amend_order_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_RESPONSE:
        return dissect_deribit_ordersapi_cancel_order_response_v10(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT:
        return dissect_deribit_ordersapi_cancel_order_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_RESPONSE:
        return dissect_deribit_ordersapi_mass_quote_response(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_REJECT:
        return dissect_deribit_ordersapi_mass_quote_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_RESPONSE:
        return dissect_deribit_ordersapi_mass_cancel_response(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_REJECT:
        return dissect_deribit_ordersapi_mass_cancel_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED:
        return dissect_deribit_ordersapi_order_filled_v10(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_CANCELED:
        return dissect_deribit_ordersapi_orders_canceled(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDER_PLACED:
        return dissect_deribit_ordersapi_order_placed_v10(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_ORDERS_PLACED:
        return dissect_deribit_ordersapi_mass_quote_orders_placed(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_MMP_TRIGGERED:
        return dissect_deribit_ordersapi_mass_quote_mmp_triggered(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_MMP_TRIGGERED:
        return dissect_deribit_ordersapi_orders_mmp_triggered(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_MMP_UNFROZEN:
        return dissect_deribit_ordersapi_mass_quote_mmp_unfrozen(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_MMP_UNFROZEN:
        return dissect_deribit_ordersapi_orders_mmp_unfrozen(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string deribit_ordersapi_messages_v01[] = {
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGON, "Logon Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGON_CONF, "Logon Conf Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGOUT, "Logout Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGGED_OUT, "Logged Out Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_HEARTBEAT, "Heartbeat Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_TEST_REQUEST, "Test Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_RESEND_REQUEST, "Resend Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_GAP_FILL, "Gap Fill Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_REJECT, "Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_REQUEST, "New Order Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_REQUEST, "Amend Order Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REQUEST, "Cancel Order Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_REQUEST, "Mass Quote Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_REQUEST, "Mass Cancel Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_CANCEL_REQUEST, "Mass Quote Cancel Request Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_RESPONSE, "New Order Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_REJECT, "New Order Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_RESPONSE, "Amend Order Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_REJECT, "Amend Order Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_RESPONSE, "Cancel Order Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT, "Cancel Order Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_RESPONSE, "Mass Quote Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_REJECT, "Mass Quote Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_RESPONSE, "Mass Cancel Response Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_REJECT, "Mass Cancel Reject Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED, "Order Filled Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_CANCELED, "Orders Canceled Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDER_PLACED, "Order Placed Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_ORDERS_PLACED, "Mass Quote Orders Placed Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_MMP_TRIGGERED, "Mass Quote Mmp Triggered Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_MMP_TRIGGERED, "Orders Mmp Triggered Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_MMP_UNFROZEN, "Mass Quote Mmp Unfrozen Message" },
    { DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_MMP_UNFROZEN, "Orders Mmp Unfrozen Message" },
    { 0, NULL }
};

/* Payload: dispatch on template_id */
static unsigned
dissect_deribit_ordersapi_payload_v01(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    switch (template_id) {
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGON:
        return dissect_deribit_ordersapi_logon_v01(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGON_CONF:
        return dissect_deribit_ordersapi_logon_conf_v01(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGOUT:
        return dissect_deribit_ordersapi_logout(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGGED_OUT:
        return dissect_deribit_ordersapi_logged_out(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_HEARTBEAT:
        return dissect_deribit_ordersapi_heartbeat(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_TEST_REQUEST:
        return dissect_deribit_ordersapi_test_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_RESEND_REQUEST:
        return dissect_deribit_ordersapi_resend_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GAP_FILL:
        return dissect_deribit_ordersapi_gap_fill(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_REJECT:
        return dissect_deribit_ordersapi_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_REQUEST:
        return dissect_deribit_ordersapi_new_order_request_v01(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_REQUEST:
        return dissect_deribit_ordersapi_amend_order_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REQUEST:
        return dissect_deribit_ordersapi_cancel_order_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_REQUEST:
        return dissect_deribit_ordersapi_mass_quote_request_v01(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_REQUEST:
        return dissect_deribit_ordersapi_mass_cancel_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_CANCEL_REQUEST:
        return dissect_deribit_ordersapi_mass_quote_cancel_request(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_RESPONSE:
        return dissect_deribit_ordersapi_new_order_response_v01(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_REJECT:
        return dissect_deribit_ordersapi_new_order_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_RESPONSE:
        return dissect_deribit_ordersapi_amend_order_response(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_REJECT:
        return dissect_deribit_ordersapi_amend_order_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_RESPONSE:
        return dissect_deribit_ordersapi_cancel_order_response_v01(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT:
        return dissect_deribit_ordersapi_cancel_order_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_RESPONSE:
        return dissect_deribit_ordersapi_mass_quote_response(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_REJECT:
        return dissect_deribit_ordersapi_mass_quote_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_RESPONSE:
        return dissect_deribit_ordersapi_mass_cancel_response(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_REJECT:
        return dissect_deribit_ordersapi_mass_cancel_reject(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED:
        return dissect_deribit_ordersapi_order_filled_v01(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_CANCELED:
        return dissect_deribit_ordersapi_orders_canceled(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDER_PLACED:
        return dissect_deribit_ordersapi_order_placed_v01(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_ORDERS_PLACED:
        return dissect_deribit_ordersapi_mass_quote_orders_placed(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_MMP_TRIGGERED:
        return dissect_deribit_ordersapi_mass_quote_mmp_triggered(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_MMP_TRIGGERED:
        return dissect_deribit_ordersapi_orders_mmp_triggered(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_MMP_UNFROZEN:
        return dissect_deribit_ordersapi_mass_quote_mmp_unfrozen(tvb, pinfo, tree, offset);
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_MMP_UNFROZEN:
        return dissect_deribit_ordersapi_orders_mmp_unfrozen(tvb, pinfo, tree, offset);
    }

    return offset;
}

/* Show preference of the dispatched message */
static bool
deribit_ordersapi_show(uint32_t template_id)
{
    switch (template_id) {
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGON:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGON_CONF:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGOUT:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_LOGGED_OUT:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_HEARTBEAT:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_TEST_REQUEST:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_RESEND_REQUEST:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GAP_FILL:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_REJECT:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_REQUEST:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_REQUEST:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REQUEST:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_BY_ID_REQUEST:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_REQUEST:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_REQUEST:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_CANCEL_REQUEST:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_REQUEST:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_REQUEST:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_RESPONSE:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_NEW_ORDER_REJECT:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_RESPONSE:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_AMEND_ORDER_REJECT:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_RESPONSE:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_RESPONSE:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_REJECT:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_RESPONSE:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_REJECT:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_RESPONSE:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_MASS_QUOTE_MMP_STATUS_REJECT:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_RESPONSE:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_GET_ORDERS_MMP_STATUS_REJECT:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_CANCELED:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDER_PLACED:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_ORDERS_PLACED:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_MMP_TRIGGERED:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_MMP_TRIGGERED:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_MASS_QUOTE_MMP_UNFROZEN:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_ORDERS_MMP_UNFROZEN:
        return deribit_ordersapi_show_application_messages;
    case DERIBIT_ORDERSAPI_TEMPLATE_ID_POSITION_MOVED:
        return deribit_ordersapi_show_application_messages;
    }

    return true;
}

typedef struct deribit_ordersapi_parse deribit_ordersapi_parse;

struct deribit_ordersapi_parse {
    const value_string *messages;
    unsigned (*dissect)(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
};

static const deribit_ordersapi_parse deribit_ordersapi_parse_v15 = { deribit_ordersapi_messages, dissect_deribit_ordersapi_payload };
static const deribit_ordersapi_parse deribit_ordersapi_parse_v14 = { deribit_ordersapi_messages_v14, dissect_deribit_ordersapi_payload_v14 };
static const deribit_ordersapi_parse deribit_ordersapi_parse_v13 = { deribit_ordersapi_messages_v13, dissect_deribit_ordersapi_payload_v13 };
static const deribit_ordersapi_parse deribit_ordersapi_parse_v10 = { deribit_ordersapi_messages_v10, dissect_deribit_ordersapi_payload_v10 };
static const deribit_ordersapi_parse deribit_ordersapi_parse_v01 = { deribit_ordersapi_messages_v01, dissect_deribit_ordersapi_payload_v01 };

/* Parse tree of the selected version */
static const deribit_ordersapi_parse *
deribit_ordersapi_parse_for(int version)
{
    switch (version) {
    case DERIBIT_ORDERSAPI_VERSION_1_4:
        return &deribit_ordersapi_parse_v14;
    case DERIBIT_ORDERSAPI_VERSION_1_3:
        return &deribit_ordersapi_parse_v13;
    case DERIBIT_ORDERSAPI_VERSION_1_0:
        return &deribit_ordersapi_parse_v10;
    case DERIBIT_ORDERSAPI_VERSION_0_1:
        return &deribit_ordersapi_parse_v01;
    default:
        return &deribit_ordersapi_parse_v15;
    }
}

/* One length prefixed message, returns the consumed size */
static unsigned
dissect_deribit_ordersapi_message(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const deribit_ordersapi_parse *parse)
{
    uint32_t message_length = tvb_get_letohs(tvb, offset + 2);
    uint32_t template_id = tvb_get_letohs(tvb, offset + 4);

    const char *name = val_to_str(pinfo->pool, template_id, parse->messages, "Unknown (%u)");

    proto_tree *message = tree;

    if (deribit_ordersapi_show(template_id)) {
        message = proto_tree_add_subtree(tree, tvb, offset, message_length, ett_deribit_ordersapi_message, NULL, name);
    }

    unsigned position = offset;

    position = dissect_deribit_ordersapi_message_header(tvb, pinfo, message, position);

    /* What reads to the end of the message needs a buffer ending there */
    tvbuff_t *bounded = tvb_new_subset_length(tvb, 0, offset + message_length);

    position = parse->dissect(bounded, pinfo, message, position, template_id);

    /* Padding: Tcp sbe alignment padding */
    uint32_t padding = message_length - (uint32_t)(position - offset);

    if (padding > 0) {
        if (deribit_ordersapi_show_padding) {
            proto_tree_add_item(message, hf_deribit_ordersapi_padding, tvb, position, padding, ENC_NA);
        }
        position += padding;
    }

    /* The parsed fields must account for the declared length exactly */
    if (position != offset + message_length) {
        expert_add_info(pinfo, message, &ei_deribit_ordersapi_length);
    }

    /* A message of no length would be read again from the same place: the packet ends here */
    if (message_length == 0) {
        return tvb_reported_length(tvb) - offset;
    }

    return message_length;
}

/* Framed messages to the end of the stream, a partial
   frame asks the transport for its remaining bytes */
static unsigned
dissect_deribit_ordersapi_messages(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const deribit_ordersapi_parse *parse)
{
    uint32_t messages = 0;

    while (offset < tvb_reported_length(tvb)) {
        unsigned remaining = tvb_reported_length(tvb) - offset;

        if (remaining < 4) {
            pinfo->desegment_offset = (int)offset;
            pinfo->desegment_len = DESEGMENT_ONE_MORE_SEGMENT;
            if (messages > 0) { col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u SBE %s", messages, plurality(messages, "Message", "Messages")); }
            return tvb_captured_length(tvb);
        }

        unsigned frame = tvb_get_letohs(tvb, offset + 2);

        if (frame < 4) {
            break;
        }

        if (remaining < frame) {
            pinfo->desegment_offset = (int)offset;
            pinfo->desegment_len = frame - remaining;
            if (messages > 0) { col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u SBE %s", messages, plurality(messages, "Message", "Messages")); }
            return tvb_captured_length(tvb);
        }

        offset += dissect_deribit_ordersapi_message(tvb, pinfo, tree, offset, parse);
        messages++;
    }

    col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u SBE %s", messages, plurality(messages, "Message", "Messages"));

    return offset;
}

/* Packet: header then counted messages */
static int
dissect_deribit_ordersapi(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    col_set_str(pinfo->cinfo, COL_PROTOCOL, "DERIBIT/ORDERSAPI");
    col_clear(pinfo->cinfo, COL_INFO);

    proto_item *item = proto_tree_add_item(tree, proto_deribit_ordersapi, tvb, 0, -1, ENC_NA);
    proto_tree *packet = proto_item_add_subtree(item, ett_deribit_ordersapi);

    uint64_t seconds = (uint64_t)pinfo->abs_ts.secs;
    int version = deribit_ordersapi_version(seconds);

    proto_item_append_text(item, " %s", deribit_ordersapi_version_name(version));

    const deribit_ordersapi_parse *parse = deribit_ordersapi_parse_for(version);
    unsigned position = 0;

    position = dissect_deribit_ordersapi_messages(tvb, pinfo, packet, position, parse);

    return (int)position;
}

/* The fewest bytes any frame of the protocol holds, a header without messages */
#define DERIBIT_ORDERSAPI_MINIMUM_SIZE 32

/* The frame travels on a port the feed is assigned, the ports are the
   deployment's and held by preference */
static bool
deribit_ordersapi_heur_port(packet_info *pinfo)
{
    return value_is_in_range(deribit_ordersapi_pref_ports, pinfo->destport)
        || value_is_in_range(deribit_ordersapi_pref_ports, pinfo->srcport);
}

/* Protocol Id: Deribit Starbase */
static bool
deribit_ordersapi_heur_identifier(tvbuff_t *tvb)
{
    return tvb_get_uint8(tvb, 0) == 0xDB;
}

/* The first frame's declared length fits the stream */
static bool
deribit_ordersapi_heur_frame(tvbuff_t *tvb)
{
    int frame = (int)(tvb_get_letohs(tvb, 2));

    return frame >= DERIBIT_ORDERSAPI_HEADER_SIZE && frame <= (int)tvb_reported_length(tvb);
}

/* Does the frame pass every test of Packet? */
static bool
deribit_ordersapi_heur_accepts(tvbuff_t *tvb, packet_info *pinfo)
{
    if (!deribit_ordersapi_heur_port(pinfo)) {
        return false;
    }

    if (!deribit_ordersapi_heur_identifier(tvb)) {
        return false;
    }

    if (!deribit_ordersapi_heur_frame(tvb)) {
        return false;
    }

    return true;
}

/* Recognize the protocol by the port it travels on */
static bool
dissect_deribit_ordersapi_heur(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    if (tvb_captured_length(tvb) < DERIBIT_ORDERSAPI_MINIMUM_SIZE) {
        return false;
    }

    if (!deribit_ordersapi_heur_accepts(tvb, pinfo)) {
        return false;
    }

    dissect_deribit_ordersapi(tvb, pinfo, tree, data);

    return true;
}

/*
 * Deribit OrdersApi Registration
 */

void
proto_register_deribit_ordersapi(void)
{
    static hf_register_info hf[] = {

        /* Fields */
        { &hf_deribit_ordersapi_ask_order_id,
            { "Ask Order Id",
              "deribit.ordersapi.askorderid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "askOrderId",
              HFILL } },
        { &hf_deribit_ordersapi_ask_price,
            { "Ask Price",
              "deribit.ordersapi.askprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_ordersapi_format_decimal_9_64),
              0x0,
              "askPrice",
              HFILL } },
        { &hf_deribit_ordersapi_ask_price_optional,
            { "Ask Price Optional",
              "deribit.ordersapi.askpriceoptional",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_ordersapi_format_decimal_9_64_nullable),
              0x0,
              "askPrice",
              HFILL } },
        { &hf_deribit_ordersapi_ask_reject_reason,
            { "Ask Reject Reason",
              "deribit.ordersapi.askrejectreason",
              FT_INT8,
              BASE_DEC,
              VALS(deribit_ordersapi_ask_reject_reason_vals),
              0x0,
              "askRejectReason",
              HFILL } },
        { &hf_deribit_ordersapi_ask_status,
            { "Ask Status",
              "deribit.ordersapi.askstatus",
              FT_INT8,
              BASE_DEC,
              VALS(deribit_ordersapi_ask_status_vals),
              0x0,
              "askStatus",
              HFILL } },
        { &hf_deribit_ordersapi_bid_order_id,
            { "Bid Order Id",
              "deribit.ordersapi.bidorderid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "bidOrderId",
              HFILL } },
        { &hf_deribit_ordersapi_bid_price,
            { "Bid Price",
              "deribit.ordersapi.bidprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_ordersapi_format_decimal_9_64),
              0x0,
              "bidPrice",
              HFILL } },
        { &hf_deribit_ordersapi_bid_price_optional,
            { "Bid Price Optional",
              "deribit.ordersapi.bidpriceoptional",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_ordersapi_format_decimal_9_64_nullable),
              0x0,
              "bidPrice",
              HFILL } },
        { &hf_deribit_ordersapi_bid_reject_reason,
            { "Bid Reject Reason",
              "deribit.ordersapi.bidrejectreason",
              FT_INT8,
              BASE_DEC,
              VALS(deribit_ordersapi_bid_reject_reason_vals),
              0x0,
              "bidRejectReason",
              HFILL } },
        { &hf_deribit_ordersapi_bid_status,
            { "Bid Status",
              "deribit.ordersapi.bidstatus",
              FT_INT8,
              BASE_DEC,
              VALS(deribit_ordersapi_bid_status_vals),
              0x0,
              "bidStatus",
              HFILL } },
        { &hf_deribit_ordersapi_block_length,
            { "Block Length",
              "deribit.ordersapi.blocklength",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "blockLength",
              HFILL } },
        { &hf_deribit_ordersapi_cancel_order_reject_reason,
            { "Cancel Order Reject Reason",
              "deribit.ordersapi.cancelorderrejectreason",
              FT_INT8,
              BASE_DEC,
              VALS(deribit_ordersapi_cancel_order_reject_reason_vals),
              0x0,
              "reason",
              HFILL } },
        { &hf_deribit_ordersapi_cancel_reason,
            { "Cancel Reason",
              "deribit.ordersapi.cancelreason",
              FT_INT8,
              BASE_CUSTOM,
              CF_FUNC(deribit_ordersapi_format_cancel_reason),
              0x0,
              "cancelReason",
              HFILL } },
        { &hf_deribit_ordersapi_client_id,
            { "Client Id",
              "deribit.ordersapi.clientid",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "clientId",
              HFILL } },
        { &hf_deribit_ordersapi_client_order_id,
            { "Client Order Id",
              "deribit.ordersapi.clientorderid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "clientOrderId",
              HFILL } },
        { &hf_deribit_ordersapi_correlation_id,
            { "Correlation Id",
              "deribit.ordersapi.correlationid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "correlationId",
              HFILL } },
        { &hf_deribit_ordersapi_correlation_id_optional,
            { "Correlation Id Optional",
              "deribit.ordersapi.correlationidoptional",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_ordersapi_format_nullable_int64_minus9223372036854775808),
              0x0,
              "correlationId",
              HFILL } },
        { &hf_deribit_ordersapi_currency_pair_id,
            { "Currency Pair Id",
              "deribit.ordersapi.currencypairid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "currencyPairId",
              HFILL } },
        { &hf_deribit_ordersapi_delta_level,
            { "Delta Level",
              "deribit.ordersapi.deltalevel",
              FT_DOUBLE,
              BASE_NONE,
              NULL,
              0x0,
              "deltaLevel",
              HFILL } },
        { &hf_deribit_ordersapi_details_data,
            { "Details Data",
              "deribit.ordersapi.detailsdata",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_deribit_ordersapi_details_length,
            { "Details Length",
              "deribit.ordersapi.detailslength",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_deribit_ordersapi_exec_id,
            { "Exec Id",
              "deribit.ordersapi.execid",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_ordersapi_format_nullable_int64_minus9223372036854775808),
              0x0,
              "execId",
              HFILL } },
        { &hf_deribit_ordersapi_exponent,
            { "Exponent",
              "deribit.ordersapi.exponent",
              FT_INT8,
              BASE_DEC,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_deribit_ordersapi_fill_id,
            { "Fill Id",
              "deribit.ordersapi.fillid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "instrumentId",
              HFILL } },
        { &hf_deribit_ordersapi_fill_price,
            { "Fill Price",
              "deribit.ordersapi.fillprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_ordersapi_format_decimal_9_64),
              0x0,
              "fillPrice",
              HFILL } },
        { &hf_deribit_ordersapi_from_sequence_number,
            { "From Sequence Number",
              "deribit.ordersapi.fromsequencenumber",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "fromSequenceNumber",
              HFILL } },
        { &hf_deribit_ordersapi_frozen_until,
            { "Frozen Until",
              "deribit.ordersapi.frozenuntil",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "frozenUntil",
              HFILL } },
        { &hf_deribit_ordersapi_frozen_until_time,
            { "Frozen Until Time",
              "deribit.ordersapi.frozenuntiltime",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "frozenUntilTime",
              HFILL } },
        { &hf_deribit_ordersapi_heartbeat_interval_seconds,
            { "Heartbeat Interval Seconds",
              "deribit.ordersapi.heartbeatintervalseconds",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "heartbeatIntervalSeconds",
              HFILL } },
        { &hf_deribit_ordersapi_instrument_id,
            { "Instrument Id",
              "deribit.ordersapi.instrumentid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "instrumentId",
              HFILL } },
        { &hf_deribit_ordersapi_instrument_id_optional,
            { "Instrument Id Optional",
              "deribit.ordersapi.instrumentidoptional",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_ordersapi_format_nullable_int64_minus9223372036854775808),
              0x0,
              "instrumentId",
              HFILL } },
        { &hf_deribit_ordersapi_last_processed_seq_no,
            { "Last Processed Seq No",
              "deribit.ordersapi.lastprocessedseqno",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "Highest sequence number the sender has processed from the counterparty",
              HFILL } },
        { &hf_deribit_ordersapi_leg_side,
            { "Leg Side",
              "deribit.ordersapi.legside",
              FT_INT8,
              BASE_DEC,
              VALS(deribit_ordersapi_leg_side_vals),
              0x0,
              "legSide",
              HFILL } },
        { &hf_deribit_ordersapi_liquidation_notifications,
            { "Liquidation Notifications",
              "deribit.ordersapi.liquidationnotifications",
              FT_INT8,
              BASE_DEC,
              VALS(deribit_ordersapi_liquidation_notifications_vals),
              0x0,
              "liquidationNotifications",
              HFILL } },
        { &hf_deribit_ordersapi_mantissa,
            { "Mantissa",
              "deribit.ordersapi.mantissa",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_deribit_ordersapi_mantissa_optional,
            { "Mantissa Optional",
              "deribit.ordersapi.mantissaoptional",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_ordersapi_format_nullable_int64_minus9223372036854775808),
              0x0,
              "mantissa",
              HFILL } },
        { &hf_deribit_ordersapi_mass_cancel_reject_reason,
            { "Mass Cancel Reject Reason",
              "deribit.ordersapi.masscancelrejectreason",
              FT_INT8,
              BASE_DEC,
              VALS(deribit_ordersapi_mass_cancel_reject_reason_vals),
              0x0,
              "reason",
              HFILL } },
        { &hf_deribit_ordersapi_mass_quote_reject_reason,
            { "Mass Quote Reject Reason",
              "deribit.ordersapi.massquoterejectreason",
              FT_INT8,
              BASE_DEC,
              VALS(deribit_ordersapi_mass_quote_reject_reason_vals),
              0x0,
              "reason",
              HFILL } },
        { &hf_deribit_ordersapi_match_id,
            { "Match Id",
              "deribit.ordersapi.matchid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "matchId",
              HFILL } },
        { &hf_deribit_ordersapi_message_length,
            { "Message Length",
              "deribit.ordersapi.messagelength",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Total message length in bytes including this header",
              HFILL } },
        { &hf_deribit_ordersapi_mmp_group_id,
            { "Mmp Group Id",
              "deribit.ordersapi.mmpgroupid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "mmpGroupId",
              HFILL } },
        { &hf_deribit_ordersapi_mmp_status_reject_reason,
            { "Mmp Status Reject Reason",
              "deribit.ordersapi.mmpstatusrejectreason",
              FT_INT8,
              BASE_DEC,
              VALS(deribit_ordersapi_mmp_status_reject_reason_vals),
              0x0,
              "reason",
              HFILL } },
        { &hf_deribit_ordersapi_new_sequence_number,
            { "New Sequence Number",
              "deribit.ordersapi.newsequencenumber",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "newSequenceNumber",
              HFILL } },
        { &hf_deribit_ordersapi_num_in_group,
            { "Num In Group",
              "deribit.ordersapi.numingroup",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "numInGroup",
              HFILL } },
        { &hf_deribit_ordersapi_order_id,
            { "Order Id",
              "deribit.ordersapi.orderid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "orderId",
              HFILL } },
        { &hf_deribit_ordersapi_order_id_optional,
            { "Order Id Optional",
              "deribit.ordersapi.orderidoptional",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_ordersapi_format_nullable_int64_minus9223372036854775808),
              0x0,
              "orderId",
              HFILL } },
        { &hf_deribit_ordersapi_order_reject_reason,
            { "Order Reject Reason",
              "deribit.ordersapi.orderrejectreason",
              FT_INT8,
              BASE_DEC,
              VALS(deribit_ordersapi_order_reject_reason_vals),
              0x0,
              "reason",
              HFILL } },
        { &hf_deribit_ordersapi_padding,
            { "Padding",
              "deribit.ordersapi.padding",
              FT_BYTES,
              BASE_NONE,
              NULL,
              0x0,
              "Tcp sbe alignment padding",
              HFILL } },
        { &hf_deribit_ordersapi_padding_3,
            { "Padding 3",
              "deribit.ordersapi.padding3",
              FT_BYTES,
              BASE_NONE,
              NULL,
              0x0,
              "padding3",
              HFILL } },
        { &hf_deribit_ordersapi_position_move_reason,
            { "Position Move Reason",
              "deribit.ordersapi.positionmovereason",
              FT_INT8,
              BASE_DEC,
              VALS(deribit_ordersapi_position_move_reason_vals),
              0x0,
              "reason",
              HFILL } },
        { &hf_deribit_ordersapi_price,
            { "Price",
              "deribit.ordersapi.price",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_ordersapi_format_decimal_9_64),
              0x0,
              NULL,
              HFILL } },
        { &hf_deribit_ordersapi_product_type,
            { "Product Type",
              "deribit.ordersapi.producttype",
              FT_INT8,
              BASE_DEC,
              VALS(deribit_ordersapi_product_type_vals),
              0x0,
              "productType",
              HFILL } },
        { &hf_deribit_ordersapi_protocol_id,
            { "Protocol Id",
              "deribit.ordersapi.protocolid",
              FT_UINT8,
              BASE_DEC,
              VALS(deribit_ordersapi_protocol_id_vals),
              0x0,
              "Coinbase Deribit protocol identifier",
              HFILL } },
        { &hf_deribit_ordersapi_quantity_level,
            { "Quantity Level",
              "deribit.ordersapi.quantitylevel",
              FT_DOUBLE,
              BASE_NONE,
              NULL,
              0x0,
              "quantityLevel",
              HFILL } },
        { &hf_deribit_ordersapi_quote_id,
            { "Quote Id",
              "deribit.ordersapi.quoteid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "quoteId",
              HFILL } },
        { &hf_deribit_ordersapi_reason_data,
            { "Reason Data",
              "deribit.ordersapi.reasondata",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_deribit_ordersapi_reason_length,
            { "Reason Length",
              "deribit.ordersapi.reasonlength",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_deribit_ordersapi_receive_time,
            { "Receive Time",
              "deribit.ordersapi.receivetime",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "receiveTime",
              HFILL } },
        { &hf_deribit_ordersapi_ref_sequence_number,
            { "Ref Sequence Number",
              "deribit.ordersapi.refsequencenumber",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "refSequenceNumber",
              HFILL } },
        { &hf_deribit_ordersapi_reject_reason,
            { "Reject Reason",
              "deribit.ordersapi.rejectreason",
              FT_INT8,
              BASE_DEC,
              VALS(deribit_ordersapi_reject_reason_vals),
              0x0,
              "reason",
              HFILL } },
        { &hf_deribit_ordersapi_reset_seq_num,
            { "Reset Seq Num",
              "deribit.ordersapi.resetseqnum",
              FT_INT8,
              BASE_DEC,
              VALS(deribit_ordersapi_reset_seq_num_vals),
              0x0,
              "resetSeqNum",
              HFILL } },
        { &hf_deribit_ordersapi_role,
            { "Role",
              "deribit.ordersapi.role",
              FT_INT8,
              BASE_DEC,
              VALS(deribit_ordersapi_role_vals),
              0x0,
              NULL,
              HFILL } },
        { &hf_deribit_ordersapi_schema_version,
            { "Schema Version",
              "deribit.ordersapi.schemaversion",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "schemaVersion",
              HFILL } },
        { &hf_deribit_ordersapi_secret,
            { "Secret",
              "deribit.ordersapi.secret",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_deribit_ordersapi_self_match_prevention_id,
            { "Self Match Prevention Id",
              "deribit.ordersapi.selfmatchpreventionid",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(deribit_ordersapi_format_nullable_int64_minus9223372036854775808),
              0x0,
              "selfMatchPreventionId",
              HFILL } },
        { &hf_deribit_ordersapi_self_trading_mode,
            { "Self Trading Mode",
              "deribit.ordersapi.selftradingmode",
              FT_INT8,
              BASE_DEC,
              VALS(deribit_ordersapi_self_trading_mode_vals),
              0x0,
              "selfTradingMode",
              HFILL } },
        { &hf_deribit_ordersapi_send_time_ns,
            { "Send Time Ns",
              "deribit.ordersapi.sendtimens",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "UTC timestamp of when the message was sent from the gateway, nanoseconds since Unix epoch (January 1st, 1970, 00:00:00 GMT)",
              HFILL } },
        { &hf_deribit_ordersapi_sequence_number,
            { "Sequence Number",
              "deribit.ordersapi.sequencenumber",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "Outbound sequence number per session",
              HFILL } },
        { &hf_deribit_ordersapi_session_cancel_on_disconnect,
            { "Session Cancel On Disconnect",
              "deribit.ordersapi.sessioncancelondisconnect",
              FT_INT8,
              BASE_DEC,
              VALS(deribit_ordersapi_session_cancel_on_disconnect_vals),
              0x0,
              "sessionCancelOnDisconnect",
              HFILL } },
        { &hf_deribit_ordersapi_side,
            { "Side",
              "deribit.ordersapi.side",
              FT_INT8,
              BASE_DEC,
              VALS(deribit_ordersapi_side_vals),
              0x0,
              NULL,
              HFILL } },
        { &hf_deribit_ordersapi_status,
            { "Status",
              "deribit.ordersapi.status",
              FT_INT8,
              BASE_DEC,
              VALS(deribit_ordersapi_status_vals),
              0x0,
              NULL,
              HFILL } },
        { &hf_deribit_ordersapi_template_id,
            { "Template Id",
              "deribit.ordersapi.templateid",
              FT_UINT16,
              BASE_DEC,
              VALS(deribit_ordersapi_template_id_vals),
              0x0,
              "Identifier of the message type",
              HFILL } },
        { &hf_deribit_ordersapi_time_in_force,
            { "Time In Force",
              "deribit.ordersapi.timeinforce",
              FT_INT8,
              BASE_DEC,
              NULL,
              0x0,
              "timeInForce",
              HFILL } },
        { &hf_deribit_ordersapi_timestamp,
            { "Timestamp",
              "deribit.ordersapi.timestamp",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_deribit_ordersapi_to_sequence_number,
            { "To Sequence Number",
              "deribit.ordersapi.tosequencenumber",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "toSequenceNumber",
              HFILL } },
        { &hf_deribit_ordersapi_total_order_count,
            { "Total Order Count",
              "deribit.ordersapi.totalordercount",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "totalOrderCount",
              HFILL } },
        { &hf_deribit_ordersapi_trigger,
            { "Trigger",
              "deribit.ordersapi.trigger",
              FT_INT8,
              BASE_DEC,
              VALS(deribit_ordersapi_trigger_vals),
              0x0,
              NULL,
              HFILL } },
        { &hf_deribit_ordersapi_vega_level,
            { "Vega Level",
              "deribit.ordersapi.vegalevel",
              FT_DOUBLE,
              BASE_NONE,
              NULL,
              0x0,
              "vegaLevel",
              HFILL } },

        /* Bit Fields */
        { &hf_deribit_ordersapi_cancel_on_disconnect,
            { "Cancel On Disconnect",
              "deribit.ordersapi.cancelondisconnect",
              FT_BOOLEAN,
              16,
              NULL,
              0x01,
              "cancelOnDisconnect",
              HFILL } },
        { &hf_deribit_ordersapi_is_fully_filled,
            { "Is Fully Filled",
              "deribit.ordersapi.isfullyfilled",
              FT_BOOLEAN,
              8,
              NULL,
              0x02,
              "isFullyFilled",
              HFILL } },
        { &hf_deribit_ordersapi_is_last_message,
            { "Is Last Message",
              "deribit.ordersapi.islastmessage",
              FT_BOOLEAN,
              8,
              NULL,
              0x01,
              "isLastMessage",
              HFILL } },
        { &hf_deribit_ordersapi_is_liquidation,
            { "Is Liquidation",
              "deribit.ordersapi.isliquidation",
              FT_BOOLEAN,
              8,
              NULL,
              0x04,
              "isLiquidation",
              HFILL } },
        { &hf_deribit_ordersapi_is_quote,
            { "Is Quote",
              "deribit.ordersapi.isquote",
              FT_BOOLEAN,
              8,
              NULL,
              0x01,
              "isQuote",
              HFILL } },
        { &hf_deribit_ordersapi_is_resend,
            { "Is Resend",
              "deribit.ordersapi.isresend",
              FT_BOOLEAN,
              8,
              NULL,
              0x01,
              "Possibly resent message indicator",
              HFILL } },
        { &hf_deribit_ordersapi_market_limit,
            { "Market Limit",
              "deribit.ordersapi.marketlimit",
              FT_BOOLEAN,
              16,
              NULL,
              0x08,
              "marketLimit",
              HFILL } },
        { &hf_deribit_ordersapi_mmp,
            { "Mmp",
              "deribit.ordersapi.mmp",
              FT_BOOLEAN,
              16,
              NULL,
              0x10,
              NULL,
              HFILL } },
        { &hf_deribit_ordersapi_post_only,
            { "Post Only",
              "deribit.ordersapi.postonly",
              FT_BOOLEAN,
              16,
              NULL,
              0x02,
              "postOnly",
              HFILL } },
        { &hf_deribit_ordersapi_post_only_reject,
            { "Post Only Reject",
              "deribit.ordersapi.postonlyreject",
              FT_BOOLEAN,
              16,
              NULL,
              0x04,
              "postOnlyReject",
              HFILL } },
        { &hf_deribit_ordersapi_reserved_2_to_8,
            { "Reserved 2 To 8",
              "deribit.ordersapi.reserved2to8",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0xFE,
              "7 reserved bits",
              HFILL } },
        { &hf_deribit_ordersapi_reserved_3_to_8,
            { "Reserved 3 To 8",
              "deribit.ordersapi.reserved3to8",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0xFC,
              "6 reserved bits",
              HFILL } },
        { &hf_deribit_ordersapi_reserved_4_to_16,
            { "Reserved 4 To 16",
              "deribit.ordersapi.reserved4to16",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0xFFF8,
              "13 reserved bits",
              HFILL } },
        { &hf_deribit_ordersapi_reserved_4_to_8,
            { "Reserved 4 To 8",
              "deribit.ordersapi.reserved4to8",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0xF8,
              "5 reserved bits",
              HFILL } },
        { &hf_deribit_ordersapi_reserved_7_to_16,
            { "Reserved 7 To 16",
              "deribit.ordersapi.reserved7to16",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0xFFC0,
              "10 reserved bits",
              HFILL } },
        { &hf_deribit_ordersapi_reserved_bits,
            { "Reserved Bits",
              "deribit.ordersapi.reservedbits",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0xFE,
              "Bits reserved for future use",
              HFILL } },
        { &hf_deribit_ordersapi_reset_mmp,
            { "Reset Mmp",
              "deribit.ordersapi.resetmmp",
              FT_BOOLEAN,
              16,
              NULL,
              0x20,
              "resetMmp",
              HFILL } },
        { &hf_deribit_ordersapi_unused_bit_1,
            { "Unused Bit 1",
              "deribit.ordersapi.unusedbit1",
              FT_BOOLEAN,
              16,
              NULL,
              0x01,
              "1 unused bit",
              HFILL } },

        /* Bitfields */
        { &hf_deribit_ordersapi_session_flags,
            { "Session Flags",
              "deribit.ordersapi.sessionflags",
              FT_UINT8,
              BASE_HEX,
              NULL,
              0x0,
              "Uint8 bit set carrying the isResend indicator",
              HFILL } },
        { &hf_deribit_ordersapi_flags_order_flags,
            { "Flags Order Flags",
              "deribit.ordersapi.flagsorderflags",
              FT_UINT16,
              BASE_HEX,
              NULL,
              0x0,
              "OrderFlags bit set",
              HFILL } },
        { &hf_deribit_ordersapi_flags_replace_order_flags,
            { "Flags Replace Order Flags",
              "deribit.ordersapi.flagsreplaceorderflags",
              FT_UINT16,
              BASE_HEX,
              NULL,
              0x0,
              "ReplaceOrderFlags bit set",
              HFILL } },
        { &hf_deribit_ordersapi_flags_mass_quote_flags,
            { "Flags Mass Quote Flags",
              "deribit.ordersapi.flagsmassquoteflags",
              FT_UINT8,
              BASE_HEX,
              NULL,
              0x0,
              "MassQuoteFlags bit set",
              HFILL } },
        { &hf_deribit_ordersapi_bid_flags,
            { "Bid Flags",
              "deribit.ordersapi.bidflags",
              FT_UINT16,
              BASE_HEX,
              NULL,
              0x0,
              "OrderFlags bit set",
              HFILL } },
        { &hf_deribit_ordersapi_ask_flags,
            { "Ask Flags",
              "deribit.ordersapi.askflags",
              FT_UINT16,
              BASE_HEX,
              NULL,
              0x0,
              "OrderFlags bit set",
              HFILL } },
        { &hf_deribit_ordersapi_flags_order_flags_v15,
            { "Flags Order Flags",
              "deribit.ordersapi.flagsorderflags",
              FT_UINT16,
              BASE_HEX,
              NULL,
              0x0,
              "OrderFlags bit set",
              HFILL } },
        { &hf_deribit_ordersapi_flags_fill_flags,
            { "Flags Fill Flags",
              "deribit.ordersapi.flagsfillflags",
              FT_UINT8,
              BASE_HEX,
              NULL,
              0x0,
              "FillFlags bit set",
              HFILL } },
        { &hf_deribit_ordersapi_flags_multi_part_event_flags,
            { "Flags Multi Part Event Flags",
              "deribit.ordersapi.flagsmultiparteventflags",
              FT_UINT8,
              BASE_HEX,
              NULL,
              0x0,
              "MultiPartEventFlags bit set",
              HFILL } },
        { &hf_deribit_ordersapi_flags_cancel_flags,
            { "Flags Cancel Flags",
              "deribit.ordersapi.flagscancelflags",
              FT_UINT8,
              BASE_HEX,
              NULL,
              0x0,
              "CancelFlags bit set",
              HFILL } },
        { &hf_deribit_ordersapi_flags_fill_flags_v14,
            { "Flags Fill Flags",
              "deribit.ordersapi.flagsfillflags",
              FT_UINT8,
              BASE_HEX,
              NULL,
              0x0,
              "FillFlags bit set",
              HFILL } },
        { &hf_deribit_ordersapi_flags_order_flags_v10,
            { "Flags Order Flags",
              "deribit.ordersapi.flagsorderflags",
              FT_UINT16,
              BASE_HEX,
              NULL,
              0x0,
              "OrderFlags bit set",
              HFILL } },
        { &hf_deribit_ordersapi_bid_flags_v10,
            { "Bid Flags",
              "deribit.ordersapi.bidflags",
              FT_UINT16,
              BASE_HEX,
              NULL,
              0x0,
              "OrderFlags bit set",
              HFILL } },
        { &hf_deribit_ordersapi_ask_flags_v10,
            { "Ask Flags",
              "deribit.ordersapi.askflags",
              FT_UINT16,
              BASE_HEX,
              NULL,
              0x0,
              "OrderFlags bit set",
              HFILL } },
    };

    static int *ett[] = {
        &ett_deribit_ordersapi,
        &ett_deribit_ordersapi_header,
        &ett_deribit_ordersapi_message,
        &ett_deribit_ordersapi_session_flags,
        &ett_deribit_ordersapi_flags_order_flags,
        &ett_deribit_ordersapi_flags_replace_order_flags,
        &ett_deribit_ordersapi_flags_mass_quote_flags,
        &ett_deribit_ordersapi_bid_flags,
        &ett_deribit_ordersapi_ask_flags,
        &ett_deribit_ordersapi_flags_order_flags_v15,
        &ett_deribit_ordersapi_flags_fill_flags,
        &ett_deribit_ordersapi_flags_multi_part_event_flags,
        &ett_deribit_ordersapi_flags_cancel_flags,
        &ett_deribit_ordersapi_flags_fill_flags_v14,
        &ett_deribit_ordersapi_flags_order_flags_v10,
        &ett_deribit_ordersapi_bid_flags_v10,
        &ett_deribit_ordersapi_ask_flags_v10,
        &ett_deribit_ordersapi_message_header,
        &ett_deribit_ordersapi_reason,
        &ett_deribit_ordersapi_details,
        &ett_deribit_ordersapi_quantity,
        &ett_deribit_ordersapi_show_qty,
        &ett_deribit_ordersapi_mass_quote_request_message_quotes_groups,
        &ett_deribit_ordersapi_group_size_encoding,
        &ett_deribit_ordersapi_mass_quote_request_message_quotes_group,
        &ett_deribit_ordersapi_bid_qty,
        &ett_deribit_ordersapi_ask_qty,
        &ett_deribit_ordersapi_total_filled,
        &ett_deribit_ordersapi_visible_qty,
        &ett_deribit_ordersapi_new_order_response_message_fills_groups,
        &ett_deribit_ordersapi_new_order_response_message_fills_group,
        &ett_deribit_ordersapi_fill_qty,
        &ett_deribit_ordersapi_new_order_response_message_legs_groups,
        &ett_deribit_ordersapi_new_order_response_message_legs_group,
        &ett_deribit_ordersapi_amend_order_response_message_fills_groups,
        &ett_deribit_ordersapi_amend_order_response_message_fills_group,
        &ett_deribit_ordersapi_amend_order_response_message_legs_groups,
        &ett_deribit_ordersapi_amend_order_response_message_legs_group,
        &ett_deribit_ordersapi_quantity_v15,
        &ett_deribit_ordersapi_total_filled_v15,
        &ett_deribit_ordersapi_mass_quote_response_message_quotes_groups,
        &ett_deribit_ordersapi_mass_quote_response_message_quotes_group,
        &ett_deribit_ordersapi_bid_filled_qty,
        &ett_deribit_ordersapi_ask_filled_qty,
        &ett_deribit_ordersapi_mass_quote_response_message_bid_fills_groups,
        &ett_deribit_ordersapi_mass_quote_response_message_bid_fills_group,
        &ett_deribit_ordersapi_mass_quote_response_message_ask_fills_groups,
        &ett_deribit_ordersapi_mass_quote_response_message_ask_fills_group,
        &ett_deribit_ordersapi_mass_quote_response_message_legs_groups,
        &ett_deribit_ordersapi_mass_quote_response_message_legs_group,
        &ett_deribit_ordersapi_order_filled_message_fills_groups,
        &ett_deribit_ordersapi_order_filled_message_fills_group,
        &ett_deribit_ordersapi_order_filled_message_legs_groups,
        &ett_deribit_ordersapi_order_filled_message_legs_group,
        &ett_deribit_ordersapi_orders_canceled_message_orders_groups,
        &ett_deribit_ordersapi_orders_canceled_message_orders_group,
        &ett_deribit_ordersapi_order_placed_message_fills_groups,
        &ett_deribit_ordersapi_order_placed_message_fills_group,
        &ett_deribit_ordersapi_order_placed_message_legs_groups,
        &ett_deribit_ordersapi_order_placed_message_legs_group,
        &ett_deribit_ordersapi_mass_quote_orders_placed_message_orders_groups,
        &ett_deribit_ordersapi_mass_quote_orders_placed_message_orders_group,
        &ett_deribit_ordersapi_mass_quote_orders_placed_message_fills_groups,
        &ett_deribit_ordersapi_mass_quote_orders_placed_message_fills_group,
        &ett_deribit_ordersapi_mass_quote_orders_placed_message_legs_groups,
        &ett_deribit_ordersapi_mass_quote_orders_placed_message_legs_group,
        &ett_deribit_ordersapi_order_filled_message_fills_groups_v14,
        &ett_deribit_ordersapi_order_filled_message_fills_group_v14,
        &ett_deribit_ordersapi_mass_quote_request_message_quotes_groups_v10,
        &ett_deribit_ordersapi_mass_quote_request_message_quotes_group_v10,
    };

    static ei_register_info ei[] = {
        { &ei_deribit_ordersapi_length,
            { "deribit.ordersapi.length.invalid",
              PI_MALFORMED,
              PI_ERROR,
              "Message length does not account for the parsed fields",
              EXPFILL } },
    };

    proto_deribit_ordersapi = proto_register_protocol("Deribit OrdersApi", "DERIBIT/ORDERSAPI", "deribit.ordersapi");

    proto_register_field_array(proto_deribit_ordersapi, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    expert_module_t *expert_deribit_ordersapi = expert_register_protocol(proto_deribit_ordersapi);
    expert_register_field_array(expert_deribit_ordersapi, ei, array_length(ei));

    module_t *preferences = prefs_register_protocol(proto_deribit_ordersapi, NULL);

    prefs_register_enum_preference(
        preferences,
        "version",
        "Protocol version",
        "Version used when dissecting, Automatic selects by the packet send time",
        &deribit_ordersapi_pref_version,
        deribit_ordersapi_pref_version_vals,
        false);

    prefs_register_bool_preference(
        preferences,
        "show.headers",
        "Show Headers",
        "Show Headers in the protocol tree",
        &deribit_ordersapi_show_headers);

    prefs_register_bool_preference(
        preferences,
        "show.applicationmessages",
        "Show Application Messages",
        "Show Application Messages in the protocol tree",
        &deribit_ordersapi_show_application_messages);

    prefs_register_bool_preference(
        preferences,
        "show.structs",
        "Show Structs",
        "Show Structs in the protocol tree",
        &deribit_ordersapi_show_structs);

    prefs_register_bool_preference(
        preferences,
        "show.padding",
        "Show Padding",
        "Show padding bytes in the protocol tree",
        &deribit_ordersapi_show_padding);

    prefs_register_uint_preference(
        preferences,
        "decimal.places",
        "Decimal places",
        "Decimal places shown for scaled fields, the default is the full wire precision",
        10,
        &deribit_ordersapi_pref_decimal_places);

    prefs_register_bool_preference(
        preferences,
        "show.indexes",
        "Show Indexes",
        "Number the entries of a repeating group in the protocol tree",
        &deribit_ordersapi_pref_show_indexes);

    range_convert_str(
        wmem_epan_scope(),
        &deribit_ordersapi_pref_ports,
        DERIBIT_ORDERSAPI_PORTS_PREFERENCE_DEFAULT,
        DERIBIT_ORDERSAPI_PORTS_PREFERENCE_MAXIMUM);
    prefs_register_range_preference(
        preferences,
        "ports",
        "Ports",
        "Ports this feed arrives on, set to the ports the exchange assigned this deployment",
        &deribit_ordersapi_pref_ports,
        DERIBIT_ORDERSAPI_PORTS_PREFERENCE_MAXIMUM);

    deribit_ordersapi_handle = register_dissector("deribit.ordersapi", dissect_deribit_ordersapi, proto_deribit_ordersapi);
}

void
proto_reg_handoff_deribit_ordersapi(void)
{
    heur_dissector_add("tcp", dissect_deribit_ordersapi_heur, "Deribit OrdersApi over TCP",
        "deribit_ordersapi_tcp", proto_deribit_ordersapi, HEURISTIC_ENABLE);

    dissector_add_for_decode_as("tcp.port", deribit_ordersapi_handle);
}
