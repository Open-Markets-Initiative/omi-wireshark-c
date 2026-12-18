/* packet-coinbasederivatives-ordersapi.c
 * CoinbaseDerivatives OrdersApi Wireshark Dissector
 *
 * Protocol:
 *   Organization: Coinbase
 *   Selection: automatic by send time, or forced by preference
 *   Versions:
 *     Version  Publication
 *     1.8      Friday, September 5, 2025
 *     1.7      Tuesday, July 1, 2025
 *     1.6      Friday, October 13, 2023
 *     1.5      Thursday, April 14, 2022
 *     1.4      Monday, July 27, 2020
 *     1.3      Monday, July 27, 2020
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
#include <epan/proto_data.h>
#include <wsutil/array.h>
#include <wsutil/str_util.h>

void proto_register_coinbasederivatives_ordersapi(void);
void proto_reg_handoff_coinbasederivatives_ordersapi(void);

static dissector_handle_t coinbasederivatives_ordersapi_handle;

static int proto_coinbasederivatives_ordersapi;

/*
 * CoinbaseDerivatives OrdersApi Header
 */

#define COINBASEDERIVATIVES_ORDERSAPI_HEADER_SIZE 32 /* Sbe Message */

/*
 * CoinbaseDerivatives OrdersApi Field Handles
 */

static int hf_coinbasederivatives_ordersapi_account;
static int hf_coinbasederivatives_ordersapi_available_qty;
static int hf_coinbasederivatives_ordersapi_begin_exec_id;
static int hf_coinbasederivatives_ordersapi_block_length;
static int hf_coinbasederivatives_ordersapi_cancel_order_reject_details;
static int hf_coinbasederivatives_ordersapi_cancel_order_reject_reason;
static int hf_coinbasederivatives_ordersapi_cancel_reason;
static int hf_coinbasederivatives_ordersapi_canceled_count;
static int hf_coinbasederivatives_ordersapi_client_order_id;
static int hf_coinbasederivatives_ordersapi_correlation_id;
static int hf_coinbasederivatives_ordersapi_current_session_only;
static int hf_coinbasederivatives_ordersapi_data_length;
static int hf_coinbasederivatives_ordersapi_data_value;
static int hf_coinbasederivatives_ordersapi_details;
static int hf_coinbasederivatives_ordersapi_end_exec_id;
static int hf_coinbasederivatives_ordersapi_error_message;
static int hf_coinbasederivatives_ordersapi_event_resend_reject_details;
static int hf_coinbasederivatives_ordersapi_event_resend_reject_details_v15;
static int hf_coinbasederivatives_ordersapi_exec_id;
static int hf_coinbasederivatives_ordersapi_fill_price;
static int hf_coinbasederivatives_ordersapi_fill_price_v13;
static int hf_coinbasederivatives_ordersapi_fill_qty;
static int hf_coinbasederivatives_ordersapi_filled_vwap;
static int hf_coinbasederivatives_ordersapi_from_sequence_number;
static int hf_coinbasederivatives_ordersapi_gap_fill_padding;
static int hf_coinbasederivatives_ordersapi_good_til_date;
static int hf_coinbasederivatives_ordersapi_heartbeat_interval_seconds;
static int hf_coinbasederivatives_ordersapi_instrument_id;
static int hf_coinbasederivatives_ordersapi_instrument_status;
static int hf_coinbasederivatives_ordersapi_is_aggressor;
static int hf_coinbasederivatives_ordersapi_is_last_message;
static int hf_coinbasederivatives_ordersapi_is_resend;
static int hf_coinbasederivatives_ordersapi_last_exec_id;
static int hf_coinbasederivatives_ordersapi_last_processed_fill_id;
static int hf_coinbasederivatives_ordersapi_last_processed_seq_no;
static int hf_coinbasederivatives_ordersapi_leg_1_fill_price;
static int hf_coinbasederivatives_ordersapi_leg_1_fill_price_v13;
static int hf_coinbasederivatives_ordersapi_leg_2_fill_price;
static int hf_coinbasederivatives_ordersapi_leg_2_fill_price_v13;
static int hf_coinbasederivatives_ordersapi_limit_price;
static int hf_coinbasederivatives_ordersapi_limit_price_v13;
static int hf_coinbasederivatives_ordersapi_logout_reason;
static int hf_coinbasederivatives_ordersapi_match_id;
static int hf_coinbasederivatives_ordersapi_message_length;
static int hf_coinbasederivatives_ordersapi_min_qty;
static int hf_coinbasederivatives_ordersapi_new_limit_price;
static int hf_coinbasederivatives_ordersapi_new_limit_price_v13;
static int hf_coinbasederivatives_ordersapi_new_order_flags;
static int hf_coinbasederivatives_ordersapi_new_order_padding;
static int hf_coinbasederivatives_ordersapi_new_quantity;
static int hf_coinbasederivatives_ordersapi_new_sequence_number;
static int hf_coinbasederivatives_ordersapi_num_users_affected;
static int hf_coinbasederivatives_ordersapi_only_current_session;
static int hf_coinbasederivatives_ordersapi_order_id;
static int hf_coinbasederivatives_ordersapi_order_id_optional;
static int hf_coinbasederivatives_ordersapi_order_reject_details;
static int hf_coinbasederivatives_ordersapi_order_reject_reason;
static int hf_coinbasederivatives_ordersapi_padding;
static int hf_coinbasederivatives_ordersapi_password;
static int hf_coinbasederivatives_ordersapi_post_only;
static int hf_coinbasederivatives_ordersapi_product_id;
static int hf_coinbasederivatives_ordersapi_protocol_id;
static int hf_coinbasederivatives_ordersapi_quantity;
static int hf_coinbasederivatives_ordersapi_receive_time;
static int hf_coinbasederivatives_ordersapi_ref_sequence_number;
static int hf_coinbasederivatives_ordersapi_reject_reason;
static int hf_coinbasederivatives_ordersapi_request_time;
static int hf_coinbasederivatives_ordersapi_request_trading_lock;
static int hf_coinbasederivatives_ordersapi_resend_reject_reason;
static int hf_coinbasederivatives_ordersapi_resent_event_count;
static int hf_coinbasederivatives_ordersapi_reserved;
static int hf_coinbasederivatives_ordersapi_reserved_2_to_8;
static int hf_coinbasederivatives_ordersapi_reserved_bits;
static int hf_coinbasederivatives_ordersapi_reserved_byte;
static int hf_coinbasederivatives_ordersapi_reset_seq_num;
static int hf_coinbasederivatives_ordersapi_schema_id;
static int hf_coinbasederivatives_ordersapi_security_type;
static int hf_coinbasederivatives_ordersapi_send_time_epoch_nanos;
static int hf_coinbasederivatives_ordersapi_sequence_number;
static int hf_coinbasederivatives_ordersapi_server_time;
static int hf_coinbasederivatives_ordersapi_session_flags;
static int hf_coinbasederivatives_ordersapi_side;
static int hf_coinbasederivatives_ordersapi_symbol;
static int hf_coinbasederivatives_ordersapi_template_id;
static int hf_coinbasederivatives_ordersapi_time_in_force;
static int hf_coinbasederivatives_ordersapi_timestamp;
static int hf_coinbasederivatives_ordersapi_to_sequence_number;
static int hf_coinbasederivatives_ordersapi_total_filled;
static int hf_coinbasederivatives_ordersapi_trader;
static int hf_coinbasederivatives_ordersapi_trading_instrument_status;
static int hf_coinbasederivatives_ordersapi_trading_lock_applied;
static int hf_coinbasederivatives_ordersapi_username;
static int hf_coinbasederivatives_ordersapi_version;

/*
 * CoinbaseDerivatives OrdersApi Subtrees
 */

static int ett_coinbasederivatives_ordersapi;
static int ett_coinbasederivatives_ordersapi_header;
static int ett_coinbasederivatives_ordersapi_message;
static int ett_coinbasederivatives_ordersapi_session_flags;
static int ett_coinbasederivatives_ordersapi_new_order_flags;
static int ett_coinbasederivatives_ordersapi_message_header;
static int ett_coinbasederivatives_ordersapi_data;

/*
 * CoinbaseDerivatives OrdersApi Expert Information
 */

static expert_field ei_coinbasederivatives_ordersapi_length;

/*
 * CoinbaseDerivatives OrdersApi Preferences
 */


#define COINBASEDERIVATIVES_ORDERSAPI_VERSION_AUTOMATIC 0
#define COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_8     1
#define COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_7     2
#define COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_6     3
#define COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_5     4
#define COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_4     5
#define COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_3     6

static const enum_val_t coinbasederivatives_ordersapi_pref_version_vals[] = {
    { "automatic", "Automatic (by send time)", COINBASEDERIVATIVES_ORDERSAPI_VERSION_AUTOMATIC },
    { "v1.8", "1.8", COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_8 },
    { "v1.7", "1.7", COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_7 },
    { "v1.6", "1.6", COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_6 },
    { "v1.5", "1.5", COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_5 },
    { "v1.4", "1.4", COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_4 },
    { "v1.3", "1.3", COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_3 },
    { NULL, NULL, 0 }
};

/* The version a frame was read with, for the protocol line */
static const char *
coinbasederivatives_ordersapi_version_name(int version)
{
    switch (version) {
    case COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_8:
        return "1.8";
    case COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_7:
        return "1.7";
    case COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_6:
        return "1.6";
    case COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_5:
        return "1.5";
    case COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_4:
        return "1.4";
    case COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_3:
        return "1.3";
    }

    return "";
}

static int coinbasederivatives_ordersapi_pref_version = COINBASEDERIVATIVES_ORDERSAPI_VERSION_AUTOMATIC;

/* Version effective times, seconds since the unix epoch */
#define COINBASEDERIVATIVES_ORDERSAPI_EFFECTIVE_1_8 UINT64_C(1757030400) /* 2025-09-05 */
#define COINBASEDERIVATIVES_ORDERSAPI_EFFECTIVE_1_7 UINT64_C(1751328000) /* 2025-07-01 */
#define COINBASEDERIVATIVES_ORDERSAPI_EFFECTIVE_1_6 UINT64_C(1697155200) /* 2023-10-13 */
#define COINBASEDERIVATIVES_ORDERSAPI_EFFECTIVE_1_5 UINT64_C(1649894400) /* 2022-04-14 */
#define COINBASEDERIVATIVES_ORDERSAPI_EFFECTIVE_1_4 UINT64_C(1595808000) /* 2020-07-27 */

/* Show preferences, one per message and struct */
static bool coinbasederivatives_ordersapi_show_headers = true;
static bool coinbasederivatives_ordersapi_show_schema_messages = true;
static bool coinbasederivatives_ordersapi_show_application_messages = true;
static bool coinbasederivatives_ordersapi_show_structs = true;

/* Show padding preference */

static bool coinbasederivatives_ordersapi_show_padding = false;

/* Decimal places shown, the wire precision by default */

static unsigned coinbasederivatives_ordersapi_pref_decimal_places = 9;

/*
 * CoinbaseDerivatives OrdersApi Methods
 */

/* Can the version have written the schema the frame declares? */
static bool
coinbasederivatives_ordersapi_declares(int declared, int version)
{
    switch (declared) {
    case 2: return version == COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_8;
    case 8: return version == COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_8;
    case 0: return version == COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_7 || version == COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_6 || version == COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_5 || version == COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_4 || version == COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_3;
    case 7: return version == COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_7;
    case 6: return version == COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_6;
    case 3: return version == COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_5 || version == COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_4 || version == COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_3;
    default: return true;
    }
}

/* Select the protocol version, from the preference or the capture
   clock in seconds since the unix epoch, among the versions that
   can have written the schema the frame declares */
static int
coinbasederivatives_ordersapi_version(uint64_t seconds, int declared)
{
    if (coinbasederivatives_ordersapi_pref_version != COINBASEDERIVATIVES_ORDERSAPI_VERSION_AUTOMATIC) {
        return coinbasederivatives_ordersapi_pref_version;
    }

    if (seconds >= COINBASEDERIVATIVES_ORDERSAPI_EFFECTIVE_1_8 && coinbasederivatives_ordersapi_declares(declared, COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_8)) {
        return COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_8;
    }

    if (seconds >= COINBASEDERIVATIVES_ORDERSAPI_EFFECTIVE_1_7 && coinbasederivatives_ordersapi_declares(declared, COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_7)) {
        return COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_7;
    }

    if (seconds >= COINBASEDERIVATIVES_ORDERSAPI_EFFECTIVE_1_6 && coinbasederivatives_ordersapi_declares(declared, COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_6)) {
        return COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_6;
    }

    if (seconds >= COINBASEDERIVATIVES_ORDERSAPI_EFFECTIVE_1_5 && coinbasederivatives_ordersapi_declares(declared, COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_5)) {
        return COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_5;
    }

    if (seconds >= COINBASEDERIVATIVES_ORDERSAPI_EFFECTIVE_1_4 && coinbasederivatives_ordersapi_declares(declared, COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_4)) {
        return COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_4;
    }

    if (coinbasederivatives_ordersapi_declares(declared, COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_3)) {
        return COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_3;
    }

    if (coinbasederivatives_ordersapi_declares(declared, COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_4)) {
        return COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_4;
    }

    if (coinbasederivatives_ordersapi_declares(declared, COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_5)) {
        return COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_5;
    }

    if (coinbasederivatives_ordersapi_declares(declared, COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_6)) {
        return COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_6;
    }

    if (coinbasederivatives_ordersapi_declares(declared, COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_7)) {
        return COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_7;
    }

    return COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_8;
}

/* Round the fraction to the preferred decimal places, half away from zero */
static void
coinbasederivatives_ordersapi_decimal_places(char *buf)
{
    char *point = strchr(buf, '.');

    if (point == NULL) {
        return;
    }

    unsigned places = coinbasederivatives_ordersapi_pref_decimal_places;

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
coinbasederivatives_ordersapi_format_decimal_9_64(char *buf, uint64_t raw)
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

    coinbasederivatives_ordersapi_decimal_places(buf);
}

/* Format an implied 9 decimal place value */
static void
coinbasederivatives_ordersapi_format_decimal_9_64_nullable(char *buf, uint64_t raw)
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

    coinbasederivatives_ordersapi_decimal_places(buf);
}

/* Format a nullable integer, the label alone for the sentinel */
static void
coinbasederivatives_ordersapi_format_nullable_int32_minus2147483648(char *buf, uint32_t raw)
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
coinbasederivatives_ordersapi_format_nullable_int64_minus9223372036854775808(char *buf, uint64_t raw)
{
    int64_t value = (int64_t)raw;

    if (value == INT64_MIN) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%" PRId64, value);
}

/* Format a nullable integer, the label alone for the sentinel */
static void
coinbasederivatives_ordersapi_format_nullable_uint32_0(char *buf, uint32_t raw)
{
    uint64_t value = (uint32_t)raw;

    if (value == 0) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%" PRIu64, value);
}

/*
 * CoinbaseDerivatives OrdersApi Fields
 */

/* Account */
#define COINBASEDERIVATIVES_ORDERSAPI_ACCOUNT_SIZE 16

static unsigned
parse_coinbasederivatives_ordersapi_account(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_account, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_ACCOUNT_SIZE, ENC_ASCII);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_ACCOUNT_SIZE;
}

/* Available Qty */
#define COINBASEDERIVATIVES_ORDERSAPI_AVAILABLE_QTY_SIZE 4

static unsigned
parse_coinbasederivatives_ordersapi_available_qty(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_available_qty, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_AVAILABLE_QTY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_AVAILABLE_QTY_SIZE;
}

/* Begin Exec Id */
#define COINBASEDERIVATIVES_ORDERSAPI_BEGIN_EXEC_ID_SIZE 8

static unsigned
parse_coinbasederivatives_ordersapi_begin_exec_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_begin_exec_id, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_BEGIN_EXEC_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_BEGIN_EXEC_ID_SIZE;
}

/* Block Length */
#define COINBASEDERIVATIVES_ORDERSAPI_BLOCK_LENGTH_SIZE 2

static unsigned
parse_coinbasederivatives_ordersapi_block_length(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_block_length, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_BLOCK_LENGTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_BLOCK_LENGTH_SIZE;
}

/* Cancel Order Reject Details */
#define COINBASEDERIVATIVES_ORDERSAPI_CANCEL_ORDER_REJECT_DETAILS_SIZE 31

static unsigned
parse_coinbasederivatives_ordersapi_cancel_order_reject_details(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_cancel_order_reject_details, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_CANCEL_ORDER_REJECT_DETAILS_SIZE, ENC_ASCII);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_CANCEL_ORDER_REJECT_DETAILS_SIZE;
}

/* Cancel Order Reject Reason */
#define COINBASEDERIVATIVES_ORDERSAPI_CANCEL_ORDER_REJECT_REASON_SIZE 1

static const value_string coinbasederivatives_ordersapi_cancel_order_reject_reason_vals[] = {
    { 1, "Error" },
    { 2, "Unknown Order" },
    { 3, "Order Filled" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_ordersapi_cancel_order_reject_reason(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_cancel_order_reject_reason, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_CANCEL_ORDER_REJECT_REASON_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_CANCEL_ORDER_REJECT_REASON_SIZE;
}

/* Cancel Reason */
#define COINBASEDERIVATIVES_ORDERSAPI_CANCEL_REASON_SIZE 1

static const value_string coinbasederivatives_ordersapi_cancel_reason_vals[] = {
    { 0, "Expired" },
    { 1, "Canceled By User" },
    { 2, "Self Match Prevention" },
    { 3, "Client Disconnect" },
    { 4, "Price Limit" },
    { 5, "Admin Cancel" },
    { 6, "Mass Cancel" },
    { 7, "Stream Replaced" },
    { 8, "Active Limit Exceeded" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_ordersapi_cancel_reason(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_cancel_reason, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_CANCEL_REASON_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_CANCEL_REASON_SIZE;
}

/* Canceled Count */
#define COINBASEDERIVATIVES_ORDERSAPI_CANCELED_COUNT_SIZE 4

static unsigned
parse_coinbasederivatives_ordersapi_canceled_count(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_canceled_count, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_CANCELED_COUNT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_CANCELED_COUNT_SIZE;
}

/* Client Order Id */
#define COINBASEDERIVATIVES_ORDERSAPI_CLIENT_ORDER_ID_SIZE 8

static unsigned
parse_coinbasederivatives_ordersapi_client_order_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_client_order_id, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_CLIENT_ORDER_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_CLIENT_ORDER_ID_SIZE;
}

/* Correlation Id */
#define COINBASEDERIVATIVES_ORDERSAPI_CORRELATION_ID_SIZE 8

static unsigned
parse_coinbasederivatives_ordersapi_correlation_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_correlation_id, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_CORRELATION_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_CORRELATION_ID_SIZE;
}

/* Current Session Only */
#define COINBASEDERIVATIVES_ORDERSAPI_CURRENT_SESSION_ONLY_SIZE 1

static const value_string coinbasederivatives_ordersapi_current_session_only_vals[] = {
    { 0, "False" },
    { 1, "True" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_ordersapi_current_session_only(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_current_session_only, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_CURRENT_SESSION_ONLY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_CURRENT_SESSION_ONLY_SIZE;
}

/* Data Length */
#define COINBASEDERIVATIVES_ORDERSAPI_DATA_LENGTH_SIZE 1

static unsigned
parse_coinbasederivatives_ordersapi_data_length(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_data_length, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_DATA_LENGTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_DATA_LENGTH_SIZE;
}

static unsigned
parse_coinbasederivatives_ordersapi_data_value(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset, unsigned size)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_data_value, tvb, offset, size, ENC_NA);

    return offset + size;
}

/* Details */
#define COINBASEDERIVATIVES_ORDERSAPI_DETAILS_SIZE 64

static unsigned
parse_coinbasederivatives_ordersapi_details(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_details, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_DETAILS_SIZE, ENC_ASCII);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_DETAILS_SIZE;
}

/* End Exec Id */
#define COINBASEDERIVATIVES_ORDERSAPI_END_EXEC_ID_SIZE 8

static unsigned
parse_coinbasederivatives_ordersapi_end_exec_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_end_exec_id, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_END_EXEC_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_END_EXEC_ID_SIZE;
}

/* Error Message */
#define COINBASEDERIVATIVES_ORDERSAPI_ERROR_MESSAGE_SIZE 32

static unsigned
parse_coinbasederivatives_ordersapi_error_message(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_error_message, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_ERROR_MESSAGE_SIZE, ENC_ASCII);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_ERROR_MESSAGE_SIZE;
}

/* Event Resend Reject Details */
#define COINBASEDERIVATIVES_ORDERSAPI_EVENT_RESEND_REJECT_DETAILS_SIZE 55

static unsigned
parse_coinbasederivatives_ordersapi_event_resend_reject_details(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_event_resend_reject_details, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_EVENT_RESEND_REJECT_DETAILS_SIZE, ENC_ASCII);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_EVENT_RESEND_REJECT_DETAILS_SIZE;
}

/* Event Resend Reject Details V15 */
#define COINBASEDERIVATIVES_ORDERSAPI_EVENT_RESEND_REJECT_DETAILS_V15_SIZE 23

static unsigned
parse_coinbasederivatives_ordersapi_event_resend_reject_details_v15(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_event_resend_reject_details_v15, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_EVENT_RESEND_REJECT_DETAILS_V15_SIZE, ENC_ASCII);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_EVENT_RESEND_REJECT_DETAILS_V15_SIZE;
}

/* Exec Id */
#define COINBASEDERIVATIVES_ORDERSAPI_EXEC_ID_SIZE 8

static unsigned
parse_coinbasederivatives_ordersapi_exec_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_exec_id, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_EXEC_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_EXEC_ID_SIZE;
}

/* Fill Price */
#define COINBASEDERIVATIVES_ORDERSAPI_FILL_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_ordersapi_fill_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_fill_price, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_FILL_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_FILL_PRICE_SIZE;
}

/* Fill Price V13 */
#define COINBASEDERIVATIVES_ORDERSAPI_FILL_PRICE_V13_SIZE 8

static unsigned
parse_coinbasederivatives_ordersapi_fill_price_v13(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_fill_price_v13, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_FILL_PRICE_V13_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_FILL_PRICE_V13_SIZE;
}

/* Fill Qty */
#define COINBASEDERIVATIVES_ORDERSAPI_FILL_QTY_SIZE 4

static unsigned
parse_coinbasederivatives_ordersapi_fill_qty(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_fill_qty, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_FILL_QTY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_FILL_QTY_SIZE;
}

/* Filled Vwap */
#define COINBASEDERIVATIVES_ORDERSAPI_FILLED_VWAP_SIZE 8

static unsigned
parse_coinbasederivatives_ordersapi_filled_vwap(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_filled_vwap, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_FILLED_VWAP_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_FILLED_VWAP_SIZE;
}

/* From Sequence Number */
#define COINBASEDERIVATIVES_ORDERSAPI_FROM_SEQUENCE_NUMBER_SIZE 4

static unsigned
parse_coinbasederivatives_ordersapi_from_sequence_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_from_sequence_number, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_FROM_SEQUENCE_NUMBER_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_FROM_SEQUENCE_NUMBER_SIZE;
}

/* Gap Fill Padding */
#define COINBASEDERIVATIVES_ORDERSAPI_GAP_FILL_PADDING_SIZE 4

static unsigned
parse_coinbasederivatives_ordersapi_gap_fill_padding(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_gap_fill_padding, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_GAP_FILL_PADDING_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_GAP_FILL_PADDING_SIZE;
}

/* Good Til Date */
#define COINBASEDERIVATIVES_ORDERSAPI_GOOD_TIL_DATE_SIZE 2

static unsigned
parse_coinbasederivatives_ordersapi_good_til_date(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_good_til_date, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_GOOD_TIL_DATE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_GOOD_TIL_DATE_SIZE;
}

/* Heartbeat Interval Seconds */
#define COINBASEDERIVATIVES_ORDERSAPI_HEARTBEAT_INTERVAL_SECONDS_SIZE 4

static unsigned
parse_coinbasederivatives_ordersapi_heartbeat_interval_seconds(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_heartbeat_interval_seconds, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_HEARTBEAT_INTERVAL_SECONDS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_HEARTBEAT_INTERVAL_SECONDS_SIZE;
}

/* Instrument Id */
#define COINBASEDERIVATIVES_ORDERSAPI_INSTRUMENT_ID_SIZE 4

static unsigned
parse_coinbasederivatives_ordersapi_instrument_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_instrument_id, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_INSTRUMENT_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_INSTRUMENT_ID_SIZE;
}

/* Instrument Status */
#define COINBASEDERIVATIVES_ORDERSAPI_INSTRUMENT_STATUS_SIZE 1

static const value_string coinbasederivatives_ordersapi_instrument_status_vals[] = {
    { 1, "Pre Open" },
    { 2, "Pre Open No Cancel" },
    { 3, "Ready To Trade" },
    { 4, "Trading Halt" },
    { 5, "Close" },
    { 6, "Post Close" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_ordersapi_instrument_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_instrument_status, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_INSTRUMENT_STATUS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_INSTRUMENT_STATUS_SIZE;
}

/* Is Aggressor */
#define COINBASEDERIVATIVES_ORDERSAPI_IS_AGGRESSOR_SIZE 1

static const value_string coinbasederivatives_ordersapi_is_aggressor_vals[] = {
    { 0, "False" },
    { 1, "True" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_ordersapi_is_aggressor(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_is_aggressor, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_IS_AGGRESSOR_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_IS_AGGRESSOR_SIZE;
}

/* Is Last Message */
#define COINBASEDERIVATIVES_ORDERSAPI_IS_LAST_MESSAGE_SIZE 1

static const value_string coinbasederivatives_ordersapi_is_last_message_vals[] = {
    { 0, "False" },
    { 1, "True" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_ordersapi_is_last_message(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_is_last_message, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_IS_LAST_MESSAGE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_IS_LAST_MESSAGE_SIZE;
}

/* Last Exec Id */
#define COINBASEDERIVATIVES_ORDERSAPI_LAST_EXEC_ID_SIZE 8

static unsigned
parse_coinbasederivatives_ordersapi_last_exec_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_last_exec_id, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_LAST_EXEC_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_LAST_EXEC_ID_SIZE;
}

/* Last Processed Fill Id */
#define COINBASEDERIVATIVES_ORDERSAPI_LAST_PROCESSED_FILL_ID_SIZE 8

static unsigned
parse_coinbasederivatives_ordersapi_last_processed_fill_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_last_processed_fill_id, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_LAST_PROCESSED_FILL_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_LAST_PROCESSED_FILL_ID_SIZE;
}

/* Last Processed Seq No */
#define COINBASEDERIVATIVES_ORDERSAPI_LAST_PROCESSED_SEQ_NO_SIZE 4

static unsigned
parse_coinbasederivatives_ordersapi_last_processed_seq_no(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_last_processed_seq_no, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_LAST_PROCESSED_SEQ_NO_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_LAST_PROCESSED_SEQ_NO_SIZE;
}

/* Leg 1 Fill Price */
#define COINBASEDERIVATIVES_ORDERSAPI_LEG_1_FILL_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_ordersapi_leg_1_fill_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_leg_1_fill_price, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_LEG_1_FILL_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_LEG_1_FILL_PRICE_SIZE;
}

/* Leg 1 Fill Price V13 */
#define COINBASEDERIVATIVES_ORDERSAPI_LEG_1_FILL_PRICE_V13_SIZE 8

static unsigned
parse_coinbasederivatives_ordersapi_leg_1_fill_price_v13(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_leg_1_fill_price_v13, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_LEG_1_FILL_PRICE_V13_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_LEG_1_FILL_PRICE_V13_SIZE;
}

/* Leg 2 Fill Price */
#define COINBASEDERIVATIVES_ORDERSAPI_LEG_2_FILL_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_ordersapi_leg_2_fill_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_leg_2_fill_price, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_LEG_2_FILL_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_LEG_2_FILL_PRICE_SIZE;
}

/* Leg 2 Fill Price V13 */
#define COINBASEDERIVATIVES_ORDERSAPI_LEG_2_FILL_PRICE_V13_SIZE 8

static unsigned
parse_coinbasederivatives_ordersapi_leg_2_fill_price_v13(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_leg_2_fill_price_v13, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_LEG_2_FILL_PRICE_V13_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_LEG_2_FILL_PRICE_V13_SIZE;
}

/* Limit Price */
#define COINBASEDERIVATIVES_ORDERSAPI_LIMIT_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_ordersapi_limit_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_limit_price, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_LIMIT_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_LIMIT_PRICE_SIZE;
}

/* Limit Price V13 */
#define COINBASEDERIVATIVES_ORDERSAPI_LIMIT_PRICE_V13_SIZE 8

static unsigned
parse_coinbasederivatives_ordersapi_limit_price_v13(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_limit_price_v13, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_LIMIT_PRICE_V13_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_LIMIT_PRICE_V13_SIZE;
}

/* Logout Reason */
#define COINBASEDERIVATIVES_ORDERSAPI_LOGOUT_REASON_SIZE 64

static unsigned
parse_coinbasederivatives_ordersapi_logout_reason(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_logout_reason, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_LOGOUT_REASON_SIZE, ENC_ASCII);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_LOGOUT_REASON_SIZE;
}

/* Match Id */
#define COINBASEDERIVATIVES_ORDERSAPI_MATCH_ID_SIZE 8

static unsigned
parse_coinbasederivatives_ordersapi_match_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_match_id, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_MATCH_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_MATCH_ID_SIZE;
}

/* Message Length */
#define COINBASEDERIVATIVES_ORDERSAPI_MESSAGE_LENGTH_SIZE 2

static unsigned
parse_coinbasederivatives_ordersapi_message_length(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_message_length, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_MESSAGE_LENGTH_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_MESSAGE_LENGTH_SIZE;
}

/* Min Qty */
#define COINBASEDERIVATIVES_ORDERSAPI_MIN_QTY_SIZE 4

static unsigned
parse_coinbasederivatives_ordersapi_min_qty(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_min_qty, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_MIN_QTY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_MIN_QTY_SIZE;
}

/* New Limit Price */
#define COINBASEDERIVATIVES_ORDERSAPI_NEW_LIMIT_PRICE_SIZE 8

static unsigned
parse_coinbasederivatives_ordersapi_new_limit_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_new_limit_price, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_NEW_LIMIT_PRICE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_NEW_LIMIT_PRICE_SIZE;
}

/* New Limit Price V13 */
#define COINBASEDERIVATIVES_ORDERSAPI_NEW_LIMIT_PRICE_V13_SIZE 8

static unsigned
parse_coinbasederivatives_ordersapi_new_limit_price_v13(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_new_limit_price_v13, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_NEW_LIMIT_PRICE_V13_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_NEW_LIMIT_PRICE_V13_SIZE;
}

/* New Order Padding */
#define COINBASEDERIVATIVES_ORDERSAPI_NEW_ORDER_PADDING_SIZE 1

static unsigned
parse_coinbasederivatives_ordersapi_new_order_padding(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_new_order_padding, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_NEW_ORDER_PADDING_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_NEW_ORDER_PADDING_SIZE;
}

/* New Quantity */
#define COINBASEDERIVATIVES_ORDERSAPI_NEW_QUANTITY_SIZE 4

static unsigned
parse_coinbasederivatives_ordersapi_new_quantity(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_new_quantity, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_NEW_QUANTITY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_NEW_QUANTITY_SIZE;
}

/* New Sequence Number */
#define COINBASEDERIVATIVES_ORDERSAPI_NEW_SEQUENCE_NUMBER_SIZE 4

static unsigned
parse_coinbasederivatives_ordersapi_new_sequence_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_new_sequence_number, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_NEW_SEQUENCE_NUMBER_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_NEW_SEQUENCE_NUMBER_SIZE;
}

/* Num Users Affected */
#define COINBASEDERIVATIVES_ORDERSAPI_NUM_USERS_AFFECTED_SIZE 4

static unsigned
parse_coinbasederivatives_ordersapi_num_users_affected(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_num_users_affected, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_NUM_USERS_AFFECTED_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_NUM_USERS_AFFECTED_SIZE;
}

/* Only Current Session */
#define COINBASEDERIVATIVES_ORDERSAPI_ONLY_CURRENT_SESSION_SIZE 1

static const value_string coinbasederivatives_ordersapi_only_current_session_vals[] = {
    { 0, "False" },
    { 1, "True" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_ordersapi_only_current_session(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_only_current_session, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_ONLY_CURRENT_SESSION_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_ONLY_CURRENT_SESSION_SIZE;
}

/* Order Id */
#define COINBASEDERIVATIVES_ORDERSAPI_ORDER_ID_SIZE 8

static unsigned
parse_coinbasederivatives_ordersapi_order_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_order_id, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_ORDER_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_ORDER_ID_SIZE;
}

/* Order Id Optional */
#define COINBASEDERIVATIVES_ORDERSAPI_ORDER_ID_OPTIONAL_SIZE 8

static unsigned
parse_coinbasederivatives_ordersapi_order_id_optional(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_order_id_optional, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_ORDER_ID_OPTIONAL_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_ORDER_ID_OPTIONAL_SIZE;
}

/* Order Reject Details */
#define COINBASEDERIVATIVES_ORDERSAPI_ORDER_REJECT_DETAILS_SIZE 47

static unsigned
parse_coinbasederivatives_ordersapi_order_reject_details(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_order_reject_details, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_ORDER_REJECT_DETAILS_SIZE, ENC_ASCII);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_ORDER_REJECT_DETAILS_SIZE;
}

/* Order Reject Reason */
#define COINBASEDERIVATIVES_ORDERSAPI_ORDER_REJECT_REASON_SIZE 1

static const value_string coinbasederivatives_ordersapi_order_reject_reason_vals[] = {
    { 1, "Error" },
    { 2, "Invalid Instrument" },
    { 3, "Cl Ord Id In Use" },
    { 8, "Validation Failure" },
    { 9, "Unknown Order" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_ordersapi_order_reject_reason(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_order_reject_reason, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_ORDER_REJECT_REASON_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_ORDER_REJECT_REASON_SIZE;
}

/* Password */
#define COINBASEDERIVATIVES_ORDERSAPI_PASSWORD_SIZE 32

static unsigned
parse_coinbasederivatives_ordersapi_password(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_password, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_PASSWORD_SIZE, ENC_ASCII);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_PASSWORD_SIZE;
}

/* Product Id */
#define COINBASEDERIVATIVES_ORDERSAPI_PRODUCT_ID_SIZE 4

static unsigned
parse_coinbasederivatives_ordersapi_product_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_product_id, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_PRODUCT_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_PRODUCT_ID_SIZE;
}

/* Protocol Id */
#define COINBASEDERIVATIVES_ORDERSAPI_PROTOCOL_ID_SIZE 1

static const value_string coinbasederivatives_ordersapi_protocol_id_vals[] = {
    { 241, "Orders Api" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_ordersapi_protocol_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_protocol_id, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_PROTOCOL_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_PROTOCOL_ID_SIZE;
}

/* Quantity */
#define COINBASEDERIVATIVES_ORDERSAPI_QUANTITY_SIZE 4

static unsigned
parse_coinbasederivatives_ordersapi_quantity(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_quantity, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_QUANTITY_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_QUANTITY_SIZE;
}

/* Receive Time */
#define COINBASEDERIVATIVES_ORDERSAPI_RECEIVE_TIME_SIZE 8

static unsigned
parse_coinbasederivatives_ordersapi_receive_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_receive_time, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_RECEIVE_TIME_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_RECEIVE_TIME_SIZE;
}

/* Ref Sequence Number */
#define COINBASEDERIVATIVES_ORDERSAPI_REF_SEQUENCE_NUMBER_SIZE 4

static unsigned
parse_coinbasederivatives_ordersapi_ref_sequence_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_ref_sequence_number, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_REF_SEQUENCE_NUMBER_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_REF_SEQUENCE_NUMBER_SIZE;
}

/* Reject Reason */
#define COINBASEDERIVATIVES_ORDERSAPI_REJECT_REASON_SIZE 4

static const value_string coinbasederivatives_ordersapi_reject_reason_vals[] = {
    { 1, "Invalid Schema Id" },
    { 2, "Invalid Template Id" },
    { 3, "Invalid Block Length" },
    { 4, "Invalid Field Value" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_ordersapi_reject_reason(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_reject_reason, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_REJECT_REASON_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_REJECT_REASON_SIZE;
}

/* Request Time */
#define COINBASEDERIVATIVES_ORDERSAPI_REQUEST_TIME_SIZE 8

static unsigned
parse_coinbasederivatives_ordersapi_request_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_request_time, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_REQUEST_TIME_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_REQUEST_TIME_SIZE;
}

/* Request Trading Lock */
#define COINBASEDERIVATIVES_ORDERSAPI_REQUEST_TRADING_LOCK_SIZE 1

static const value_string coinbasederivatives_ordersapi_request_trading_lock_vals[] = {
    { 0, "False" },
    { 1, "True" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_ordersapi_request_trading_lock(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_request_trading_lock, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_REQUEST_TRADING_LOCK_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_REQUEST_TRADING_LOCK_SIZE;
}

/* Resend Reject Reason */
#define COINBASEDERIVATIVES_ORDERSAPI_RESEND_REJECT_REASON_SIZE 1

static const value_string coinbasederivatives_ordersapi_resend_reject_reason_vals[] = {
    { 1, "Begin Exec Id Too Small" },
    { 2, "End Exec Id Too Large" },
    { 3, "Resend Already In Progress" },
    { 4, "Too Many Resend Requests" },
    { 5, "Server Error" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_ordersapi_resend_reject_reason(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_resend_reject_reason, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_RESEND_REJECT_REASON_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_RESEND_REJECT_REASON_SIZE;
}

/* Resent Event Count */
#define COINBASEDERIVATIVES_ORDERSAPI_RESENT_EVENT_COUNT_SIZE 4

static unsigned
parse_coinbasederivatives_ordersapi_resent_event_count(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_resent_event_count, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_RESENT_EVENT_COUNT_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_RESENT_EVENT_COUNT_SIZE;
}

/* Reserved */
#define COINBASEDERIVATIVES_ORDERSAPI_RESERVED_SIZE 4

static unsigned
parse_coinbasederivatives_ordersapi_reserved(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_reserved, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_RESERVED_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_RESERVED_SIZE;
}

/* Reserved Byte */
#define COINBASEDERIVATIVES_ORDERSAPI_RESERVED_BYTE_SIZE 1

static unsigned
parse_coinbasederivatives_ordersapi_reserved_byte(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_reserved_byte, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_RESERVED_BYTE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_RESERVED_BYTE_SIZE;
}

/* Reset Seq Num */
#define COINBASEDERIVATIVES_ORDERSAPI_RESET_SEQ_NUM_SIZE 1

static const value_string coinbasederivatives_ordersapi_reset_seq_num_vals[] = {
    { 0, "False" },
    { 1, "True" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_ordersapi_reset_seq_num(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_reset_seq_num, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_RESET_SEQ_NUM_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_RESET_SEQ_NUM_SIZE;
}

/* Schema Id values the dispatch switches on */
#define COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_SESSION    1100
#define COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_ORDERS_API 1101

/* Schema Id */
#define COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_SIZE 2

static const value_string coinbasederivatives_ordersapi_schema_id_vals[] = {
    { COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_SESSION, "Session" },
    { COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_ORDERS_API, "Orders Api" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_ordersapi_schema_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_schema_id, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_SIZE;
}

/* Security Type */
#define COINBASEDERIVATIVES_ORDERSAPI_SECURITY_TYPE_SIZE 1

static const value_string coinbasederivatives_ordersapi_security_type_vals[] = {
    { 0, "Futures" },
    { 1, "Options" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_ordersapi_security_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_security_type, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_SECURITY_TYPE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_SECURITY_TYPE_SIZE;
}

/* Send Time Epoch Nanos */
#define COINBASEDERIVATIVES_ORDERSAPI_SEND_TIME_EPOCH_NANOS_SIZE 8

static unsigned
parse_coinbasederivatives_ordersapi_send_time_epoch_nanos(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_send_time_epoch_nanos, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_SEND_TIME_EPOCH_NANOS_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_SEND_TIME_EPOCH_NANOS_SIZE;
}

/* Sequence Number */
#define COINBASEDERIVATIVES_ORDERSAPI_SEQUENCE_NUMBER_SIZE 4

static unsigned
parse_coinbasederivatives_ordersapi_sequence_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_sequence_number, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_SEQUENCE_NUMBER_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_SEQUENCE_NUMBER_SIZE;
}

/* Server Time */
#define COINBASEDERIVATIVES_ORDERSAPI_SERVER_TIME_SIZE 8

static unsigned
parse_coinbasederivatives_ordersapi_server_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_server_time, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_SERVER_TIME_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_SERVER_TIME_SIZE;
}

/* Side */
#define COINBASEDERIVATIVES_ORDERSAPI_SIDE_SIZE 1

static const value_string coinbasederivatives_ordersapi_side_vals[] = {
    { 1, "Buy" },
    { -1, "Sell" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_ordersapi_side(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_side, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_SIDE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_SIDE_SIZE;
}

/* Symbol */
#define COINBASEDERIVATIVES_ORDERSAPI_SYMBOL_SIZE 32

static unsigned
parse_coinbasederivatives_ordersapi_symbol(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_symbol, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_SYMBOL_SIZE, ENC_ASCII);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_SYMBOL_SIZE;
}

/* Template Id values the dispatch switches on */
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_LOGON                        100
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_LOGON_CONF                   200
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_LOGOUT                       101
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_LOGGED_OUT                   201
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_HEARTBEAT                    10
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_TEST_REQUEST                 11
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_RESEND_REQUEST               102
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_GAP_FILL                     202
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REJECT                               210
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO_REQUEST              103
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO                      203
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACCOUNT                          105
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_TRADER                           106
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACK                              205
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_NEW_ORDER                            110
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_NEW_IOC_ORDER                        111
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REPLACE_ORDER                        120
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_OBSOLETE_STREAM_ORDER                121
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REJECT                         221
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REPLACED                       220
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER                         130
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_CANCELED                       230
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT                  233
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER                    131
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_ACK                231
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_REJECT             232
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING                       132
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_ACK                   234
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_REJECT                235
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED                         240
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SPREAD_ORDER_FILLED                  241
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID_REQUEST                 150
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID                         250
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REQUEST                 152
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_COMPLETE                252
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REJECT                  253
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_RESET_OPTIONS_FILL_PROTECTION        160
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_RESET_OPTIONS_FILL_PROTECTION_ACK    260
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_RESET_OPTIONS_FILL_PROTECTION_REJECT 261

/* Template Id */
#define COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SIZE 2

static const value_string coinbasederivatives_ordersapi_template_id_vals[] = {
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_LOGON, "Session Logon Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_LOGON_CONF, "Session Logon Conf Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_LOGOUT, "Session Logout Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_LOGGED_OUT, "Session Logged Out Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_HEARTBEAT, "Session Heartbeat Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_TEST_REQUEST, "Session Test Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_RESEND_REQUEST, "Session Resend Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_GAP_FILL, "Session Gap Fill Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REJECT, "Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO_REQUEST, "Instrument Info Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO, "Instrument Info Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACCOUNT, "Set Account Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_TRADER, "Set Trader Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACK, "Set Ack Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_NEW_ORDER, "New Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_NEW_IOC_ORDER, "New Ioc Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REPLACE_ORDER, "Replace Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_OBSOLETE_STREAM_ORDER, "Obsolete Stream Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REJECT, "Order Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REPLACED, "Order Replaced Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER, "Cancel Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_CANCELED, "Order Canceled Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT, "Cancel Order Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER, "Mass Cancel Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_ACK, "Mass Cancel Order Ack Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_REJECT, "Mass Cancel Order Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING, "Unlock Trading Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_ACK, "Unlock Trading Ack Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_REJECT, "Unlock Trading Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED, "Order Filled Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SPREAD_ORDER_FILLED, "Spread Order Filled Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID_REQUEST, "Last Exec Id Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID, "Last Exec Id Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REQUEST, "Event Resend Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_COMPLETE, "Event Resend Complete Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REJECT, "Event Resend Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_RESET_OPTIONS_FILL_PROTECTION, "Reset Options Fill Protection Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_RESET_OPTIONS_FILL_PROTECTION_ACK, "Reset Options Fill Protection Ack Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_RESET_OPTIONS_FILL_PROTECTION_REJECT, "Reset Options Fill Protection Reject Message" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_ordersapi_template_id(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_template_id, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SIZE;
}

/* Time In Force */
#define COINBASEDERIVATIVES_ORDERSAPI_TIME_IN_FORCE_SIZE 1

static const value_string coinbasederivatives_ordersapi_time_in_force_vals[] = {
    { 0, "Day" },
    { 1, "Good Till Date" },
    { 0, NULL }
};

/* Format the sentinel's label alone, an enumerated value labelled */
static void
coinbasederivatives_ordersapi_format_time_in_force(char *buf, uint32_t raw)
{
    int64_t value = (int32_t)raw;

    if (value == INT8_MIN) {
        snprintf(buf, ITEM_LABEL_LENGTH, "%s", "No Value");
        return;
    }

    snprintf(buf, ITEM_LABEL_LENGTH, "%s (%" PRId64 ")", val_to_str_const(raw, coinbasederivatives_ordersapi_time_in_force_vals, "Unknown"), value);
}

static unsigned
parse_coinbasederivatives_ordersapi_time_in_force(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_time_in_force, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_TIME_IN_FORCE_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_TIME_IN_FORCE_SIZE;
}

/* Timestamp */
#define COINBASEDERIVATIVES_ORDERSAPI_TIMESTAMP_SIZE 8

static unsigned
parse_coinbasederivatives_ordersapi_timestamp(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_timestamp, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_TIMESTAMP_SIZE, ENC_TIME_NSECS | ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_TIMESTAMP_SIZE;
}

/* To Sequence Number */
#define COINBASEDERIVATIVES_ORDERSAPI_TO_SEQUENCE_NUMBER_SIZE 4

static unsigned
parse_coinbasederivatives_ordersapi_to_sequence_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_to_sequence_number, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_TO_SEQUENCE_NUMBER_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_TO_SEQUENCE_NUMBER_SIZE;
}

/* Total Filled */
#define COINBASEDERIVATIVES_ORDERSAPI_TOTAL_FILLED_SIZE 4

static unsigned
parse_coinbasederivatives_ordersapi_total_filled(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_total_filled, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_TOTAL_FILLED_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_TOTAL_FILLED_SIZE;
}

/* Trader */
#define COINBASEDERIVATIVES_ORDERSAPI_TRADER_SIZE 16

static unsigned
parse_coinbasederivatives_ordersapi_trader(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_trader, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_TRADER_SIZE, ENC_ASCII);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_TRADER_SIZE;
}

/* Trading Instrument Status */
#define COINBASEDERIVATIVES_ORDERSAPI_TRADING_INSTRUMENT_STATUS_SIZE 1

static const value_string coinbasederivatives_ordersapi_trading_instrument_status_vals[] = {
    { 0, "Ok" },
    { 1, "Temporarily Unavailable" },
    { 2, "Back Pressured" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_ordersapi_trading_instrument_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_trading_instrument_status, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_TRADING_INSTRUMENT_STATUS_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_TRADING_INSTRUMENT_STATUS_SIZE;
}

/* Trading Lock Applied */
#define COINBASEDERIVATIVES_ORDERSAPI_TRADING_LOCK_APPLIED_SIZE 1

static const value_string coinbasederivatives_ordersapi_trading_lock_applied_vals[] = {
    { 0, "False" },
    { 1, "True" },
    { 0, NULL }
};

static unsigned
parse_coinbasederivatives_ordersapi_trading_lock_applied(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_trading_lock_applied, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_TRADING_LOCK_APPLIED_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_TRADING_LOCK_APPLIED_SIZE;
}

/* Username */
#define COINBASEDERIVATIVES_ORDERSAPI_USERNAME_SIZE 16

static unsigned
parse_coinbasederivatives_ordersapi_username(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_username, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_USERNAME_SIZE, ENC_ASCII);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_USERNAME_SIZE;
}

/* Version */
#define COINBASEDERIVATIVES_ORDERSAPI_VERSION_SIZE 2

static unsigned
parse_coinbasederivatives_ordersapi_version(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_coinbasederivatives_ordersapi_version, tvb, offset, COINBASEDERIVATIVES_ORDERSAPI_VERSION_SIZE, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_VERSION_SIZE;
}

/*
 * CoinbaseDerivatives OrdersApi Structs
 */

/* Session Flags */
#define COINBASEDERIVATIVES_ORDERSAPI_SESSION_FLAGS_SIZE 1

static int * const coinbasederivatives_ordersapi_session_flags_fields[] = {
    &hf_coinbasederivatives_ordersapi_reserved_bits,
    &hf_coinbasederivatives_ordersapi_is_resend,
    NULL
};

static unsigned
parse_coinbasederivatives_ordersapi_session_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_coinbasederivatives_ordersapi_session_flags,
        ett_coinbasederivatives_ordersapi_session_flags, coinbasederivatives_ordersapi_session_flags_fields, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_SESSION_FLAGS_SIZE;
}

/* New Order Flags */
#define COINBASEDERIVATIVES_ORDERSAPI_NEW_ORDER_FLAGS_SIZE 1

static int * const coinbasederivatives_ordersapi_new_order_flags_fields[] = {
    &hf_coinbasederivatives_ordersapi_reserved_2_to_8,
    &hf_coinbasederivatives_ordersapi_post_only,
    NULL
};

static unsigned
parse_coinbasederivatives_ordersapi_new_order_flags(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_bitmask(tree, tvb, offset, hf_coinbasederivatives_ordersapi_new_order_flags,
        ett_coinbasederivatives_ordersapi_new_order_flags, coinbasederivatives_ordersapi_new_order_flags_fields, ENC_LITTLE_ENDIAN);

    return offset + COINBASEDERIVATIVES_ORDERSAPI_NEW_ORDER_FLAGS_SIZE;
}

/* Message and group dissect methods */
static unsigned dissect_coinbasederivatives_ordersapi_message_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_session(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_order(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_logon(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_logon_conf(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_logout(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_logged_out(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_heartbeat(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_test_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_resend_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_gap_fill(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_ping(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_pong(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_instrument_info_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_instrument_info(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_set_account(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_set_trader(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_set_ack(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_new_order(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_new_ioc_order(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_order_entered(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_replace_order(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_obsolete_stream_order(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_order_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_order_replaced(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_cancel_order(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_order_canceled(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_cancel_order_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_mass_cancel_order(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_mass_cancel_order_ack(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_mass_cancel_order_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_unlock_trading(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_unlock_trading_ack(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_unlock_trading_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_order_filled(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_spread_order_filled(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_last_exec_id_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_last_exec_id(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_event_resend_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_event_resend_complete(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_event_resend_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_reset_options_fill_protection(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_reset_options_fill_protection_ack(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_reset_options_fill_protection_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_session_v17(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_order_v17(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_order_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_new_order_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_order_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_new_order_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_replace_order_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_stream_order(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_event_resend_reject_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_order_v14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_new_order_v14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_replace_order_v14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_event_resend_reject_v14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_order_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_new_order_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_replace_order_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_stream_order_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_mass_cancel_order_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_order_filled_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_spread_order_filled_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_event_resend_reject_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_coinbasederivatives_ordersapi_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id);
static unsigned dissect_coinbasederivatives_ordersapi_payload_v17(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id);
static unsigned dissect_coinbasederivatives_ordersapi_payload_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id);
static unsigned dissect_coinbasederivatives_ordersapi_payload_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id);
static unsigned dissect_coinbasederivatives_ordersapi_payload_v14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id);
static unsigned dissect_coinbasederivatives_ordersapi_payload_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id);
static unsigned dissect_coinbasederivatives_ordersapi_session_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_coinbasederivatives_ordersapi_session_payload_v17(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_coinbasederivatives_ordersapi_order_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_coinbasederivatives_ordersapi_order_payload_v17(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_coinbasederivatives_ordersapi_order_payload_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_coinbasederivatives_ordersapi_order_payload_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_coinbasederivatives_ordersapi_order_payload_v14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);
static unsigned dissect_coinbasederivatives_ordersapi_order_payload_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id);

/* Message Header */
static unsigned
dissect_coinbasederivatives_ordersapi_message_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (coinbasederivatives_ordersapi_show_headers) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_coinbasederivatives_ordersapi_message_header, &item, "Message Header");
    }

    unsigned start = offset;

    offset = parse_coinbasederivatives_ordersapi_protocol_id(tvb, pinfo, group, offset);
    offset = parse_coinbasederivatives_ordersapi_session_flags(tvb, pinfo, group, offset);
    offset = parse_coinbasederivatives_ordersapi_message_length(tvb, pinfo, group, offset);
    offset = parse_coinbasederivatives_ordersapi_sequence_number(tvb, pinfo, group, offset);
    offset = parse_coinbasederivatives_ordersapi_last_processed_seq_no(tvb, pinfo, group, offset);
    offset = parse_coinbasederivatives_ordersapi_reserved(tvb, pinfo, group, offset);
    offset = parse_coinbasederivatives_ordersapi_send_time_epoch_nanos(tvb, pinfo, group, offset);
    offset = parse_coinbasederivatives_ordersapi_block_length(tvb, pinfo, group, offset);
    offset = parse_coinbasederivatives_ordersapi_template_id(tvb, pinfo, group, offset);
    offset = parse_coinbasederivatives_ordersapi_schema_id(tvb, pinfo, group, offset);
    offset = parse_coinbasederivatives_ordersapi_version(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Session Message */
static unsigned
dissect_coinbasederivatives_ordersapi_session(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;


    uint32_t template_id = tvb_get_letohs(tvb, start - 6);

    offset = dissect_coinbasederivatives_ordersapi_session_payload(tvb, pinfo, tree, offset, template_id);

    return offset;
}

/* Order Message */
static unsigned
dissect_coinbasederivatives_ordersapi_order(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;


    uint32_t template_id = tvb_get_letohs(tvb, start - 6);

    offset = dissect_coinbasederivatives_ordersapi_order_payload(tvb, pinfo, tree, offset, template_id);

    return offset;
}

/* Logon Message */
static unsigned
dissect_coinbasederivatives_ordersapi_logon(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_username(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_password(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_reset_seq_num(tvb, pinfo, tree, offset);

    return offset;
}

/* Logon Conf Message */
static unsigned
dissect_coinbasederivatives_ordersapi_logon_conf(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_heartbeat_interval_seconds(tvb, pinfo, tree, offset);

    return offset;
}

/* Logout Message */
static unsigned
dissect_coinbasederivatives_ordersapi_logout(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_logout_reason(tvb, pinfo, tree, offset);

    return offset;
}

/* Logged Out Message */
static unsigned
dissect_coinbasederivatives_ordersapi_logged_out(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_logout_reason(tvb, pinfo, tree, offset);

    return offset;
}

/* Heartbeat Message */
static unsigned
dissect_coinbasederivatives_ordersapi_heartbeat(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Test Request Message */
static unsigned
dissect_coinbasederivatives_ordersapi_test_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Resend Request Message */
static unsigned
dissect_coinbasederivatives_ordersapi_resend_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_from_sequence_number(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_to_sequence_number(tvb, pinfo, tree, offset);

    return offset;
}

/* Gap Fill Message */
static unsigned
dissect_coinbasederivatives_ordersapi_gap_fill(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_new_sequence_number(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_gap_fill_padding(tvb, pinfo, tree, offset);

    return offset;
}

/* Reject Message */
static unsigned
dissect_coinbasederivatives_ordersapi_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_ref_sequence_number(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_reject_reason(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_details(tvb, pinfo, tree, offset);

    return offset;
}

/* Ping Message */
static unsigned
dissect_coinbasederivatives_ordersapi_ping(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_request_time(tvb, pinfo, tree, offset);
    offset = dissect_coinbasederivatives_ordersapi_data(tvb, pinfo, tree, offset);

    return offset;
}

/* Data */
static unsigned
dissect_coinbasederivatives_ordersapi_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (coinbasederivatives_ordersapi_show_structs) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_coinbasederivatives_ordersapi_data, &item, "Data");
    }

    unsigned start = offset;

    offset = parse_coinbasederivatives_ordersapi_data_length(tvb, pinfo, group, offset);

    /* Data Value: spans Data Length */
    uint32_t data_value = tvb_get_uint8(tvb, start);

    if (data_value > 0) {
        offset = parse_coinbasederivatives_ordersapi_data_value(tvb, pinfo, group, offset, data_value);
    }

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Pong Message */
static unsigned
dissect_coinbasederivatives_ordersapi_pong(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_request_time(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_server_time(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_trading_instrument_status(tvb, pinfo, tree, offset);
    offset = dissect_coinbasederivatives_ordersapi_data(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument Info Request Message */
static unsigned
dissect_coinbasederivatives_ordersapi_instrument_info_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Instrument Info Message */
static unsigned
dissect_coinbasederivatives_ordersapi_instrument_info(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_security_type(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_instrument_status(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_is_last_message(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_reserved_byte(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_symbol(tvb, pinfo, tree, offset);

    return offset;
}

/* Set Account Message */
static unsigned
dissect_coinbasederivatives_ordersapi_set_account(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_account(tvb, pinfo, tree, offset);

    return offset;
}

/* Set Trader Message */
static unsigned
dissect_coinbasederivatives_ordersapi_set_trader(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_trader(tvb, pinfo, tree, offset);

    return offset;
}

/* Set Ack Message */
static unsigned
dissect_coinbasederivatives_ordersapi_set_ack(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);

    return offset;
}

/* New Order Message */
static unsigned
dissect_coinbasederivatives_ordersapi_new_order(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_limit_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_quantity(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_side(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_new_order_flags(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_good_til_date(tvb, pinfo, tree, offset);

    return offset;
}

/* New Ioc Order Message */
static unsigned
dissect_coinbasederivatives_ordersapi_new_ioc_order(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_limit_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_quantity(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_min_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_side(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Entered Message */
static unsigned
dissect_coinbasederivatives_ordersapi_order_entered(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_receive_time(tvb, pinfo, tree, offset);

    return offset;
}

/* Replace Order Message */
static unsigned
dissect_coinbasederivatives_ordersapi_replace_order(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_new_limit_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_new_quantity(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_good_til_date(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_time_in_force(tvb, pinfo, tree, offset);

    return offset;
}

/* Obsolete Stream Order Message */
static unsigned
dissect_coinbasederivatives_ordersapi_obsolete_stream_order(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_last_processed_fill_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_limit_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_quantity(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_side(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Reject Message */
static unsigned
dissect_coinbasederivatives_ordersapi_order_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_order_id_optional(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_order_reject_reason(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_order_reject_details(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Replaced Message */
static unsigned
dissect_coinbasederivatives_ordersapi_order_replaced(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_receive_time(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_total_filled(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_available_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_instrument_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Cancel Order Message */
static unsigned
dissect_coinbasederivatives_ordersapi_cancel_order(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_instrument_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Canceled Message */
static unsigned
dissect_coinbasederivatives_ordersapi_order_canceled(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_receive_time(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_total_filled(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_cancel_reason(tvb, pinfo, tree, offset);

    return offset;
}

/* Cancel Order Reject Message */
static unsigned
dissect_coinbasederivatives_ordersapi_cancel_order_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_order_id_optional(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_cancel_order_reject_reason(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_cancel_order_reject_details(tvb, pinfo, tree, offset);

    return offset;
}

/* Mass Cancel Order Message */
static unsigned
dissect_coinbasederivatives_ordersapi_mass_cancel_order(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_limit_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_side(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_current_session_only(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_request_trading_lock(tvb, pinfo, tree, offset);

    return offset;
}

/* Mass Cancel Order Ack Message */
static unsigned
dissect_coinbasederivatives_ordersapi_mass_cancel_order_ack(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_canceled_count(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_only_current_session(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_trading_lock_applied(tvb, pinfo, tree, offset);

    return offset;
}

/* Mass Cancel Order Reject Message */
static unsigned
dissect_coinbasederivatives_ordersapi_mass_cancel_order_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_error_message(tvb, pinfo, tree, offset);

    return offset;
}

/* Unlock Trading Message */
static unsigned
dissect_coinbasederivatives_ordersapi_unlock_trading(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_current_session_only(tvb, pinfo, tree, offset);

    return offset;
}

/* Unlock Trading Ack Message */
static unsigned
dissect_coinbasederivatives_ordersapi_unlock_trading_ack(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_num_users_affected(tvb, pinfo, tree, offset);

    return offset;
}

/* Unlock Trading Reject Message */
static unsigned
dissect_coinbasederivatives_ordersapi_unlock_trading_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_error_message(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Filled Message */
static unsigned
dissect_coinbasederivatives_ordersapi_order_filled(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_match_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_filled_vwap(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_total_filled(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_available_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_fill_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_fill_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_is_aggressor(tvb, pinfo, tree, offset);

    return offset;
}

/* Spread Order Filled Message */
static unsigned
dissect_coinbasederivatives_ordersapi_spread_order_filled(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_match_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_filled_vwap(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_total_filled(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_available_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_fill_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_leg_1_fill_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_leg_2_fill_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_fill_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_is_aggressor(tvb, pinfo, tree, offset);

    return offset;
}

/* Last Exec Id Request Message */
static unsigned
dissect_coinbasederivatives_ordersapi_last_exec_id_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Last Exec Id Message */
static unsigned
dissect_coinbasederivatives_ordersapi_last_exec_id(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_last_exec_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Event Resend Request Message */
static unsigned
dissect_coinbasederivatives_ordersapi_event_resend_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_begin_exec_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_end_exec_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Event Resend Complete Message */
static unsigned
dissect_coinbasederivatives_ordersapi_event_resend_complete(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_resent_event_count(tvb, pinfo, tree, offset);

    return offset;
}

/* Event Resend Reject Message */
static unsigned
dissect_coinbasederivatives_ordersapi_event_resend_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_resend_reject_reason(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_event_resend_reject_details(tvb, pinfo, tree, offset);

    return offset;
}

/* Reset Options Fill Protection Message */
static unsigned
dissect_coinbasederivatives_ordersapi_reset_options_fill_protection(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_product_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Reset Options Fill Protection Ack Message */
static unsigned
dissect_coinbasederivatives_ordersapi_reset_options_fill_protection_ack(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_product_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Reset Options Fill Protection Reject Message */
static unsigned
dissect_coinbasederivatives_ordersapi_reset_options_fill_protection_reject(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_error_message(tvb, pinfo, tree, offset);

    return offset;
}

/* Session Message */
static unsigned
dissect_coinbasederivatives_ordersapi_session_v17(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;


    uint32_t template_id = tvb_get_letohs(tvb, start - 6);

    offset = dissect_coinbasederivatives_ordersapi_session_payload_v17(tvb, pinfo, tree, offset, template_id);

    return offset;
}

/* Order Message */
static unsigned
dissect_coinbasederivatives_ordersapi_order_v17(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;


    uint32_t template_id = tvb_get_letohs(tvb, start - 6);

    offset = dissect_coinbasederivatives_ordersapi_order_payload_v17(tvb, pinfo, tree, offset, template_id);

    return offset;
}

/* Order Message */
static unsigned
dissect_coinbasederivatives_ordersapi_order_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;


    uint32_t template_id = tvb_get_letohs(tvb, start - 6);

    offset = dissect_coinbasederivatives_ordersapi_order_payload_v16(tvb, pinfo, tree, offset, template_id);

    return offset;
}

/* New Order Message V16 */
static unsigned
dissect_coinbasederivatives_ordersapi_new_order_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_limit_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_quantity(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_side(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_new_order_padding(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_good_til_date(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Message */
static unsigned
dissect_coinbasederivatives_ordersapi_order_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;


    uint32_t template_id = tvb_get_letohs(tvb, start - 6);

    offset = dissect_coinbasederivatives_ordersapi_order_payload_v15(tvb, pinfo, tree, offset, template_id);

    return offset;
}

/* New Order Message V15 */
static unsigned
dissect_coinbasederivatives_ordersapi_new_order_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_limit_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_quantity(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_side(tvb, pinfo, tree, offset);

    return offset;
}

/* Replace Order Message V15 */
static unsigned
dissect_coinbasederivatives_ordersapi_replace_order_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_new_limit_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_new_quantity(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_instrument_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Stream Order Message */
static unsigned
dissect_coinbasederivatives_ordersapi_stream_order(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_last_processed_fill_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_limit_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_quantity(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_side(tvb, pinfo, tree, offset);

    return offset;
}

/* Event Resend Reject Message V15 */
static unsigned
dissect_coinbasederivatives_ordersapi_event_resend_reject_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_resend_reject_reason(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_event_resend_reject_details_v15(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Message */
static unsigned
dissect_coinbasederivatives_ordersapi_order_v14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;


    uint32_t template_id = tvb_get_letohs(tvb, start - 6);

    offset = dissect_coinbasederivatives_ordersapi_order_payload_v14(tvb, pinfo, tree, offset, template_id);

    return offset;
}

/* New Order Message V14 */
static unsigned
dissect_coinbasederivatives_ordersapi_new_order_v14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_limit_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_quantity(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_side(tvb, pinfo, tree, offset);

    return offset;
}

/* Replace Order Message V14 */
static unsigned
dissect_coinbasederivatives_ordersapi_replace_order_v14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_new_limit_price(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_new_quantity(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_instrument_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Event Resend Reject Message V14 */
static unsigned
dissect_coinbasederivatives_ordersapi_event_resend_reject_v14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_resend_reject_reason(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_event_resend_reject_details_v15(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Message */
static unsigned
dissect_coinbasederivatives_ordersapi_order_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;


    uint32_t template_id = tvb_get_letohs(tvb, start - 6);

    offset = dissect_coinbasederivatives_ordersapi_order_payload_v13(tvb, pinfo, tree, offset, template_id);

    return offset;
}

/* New Order Message V13 */
static unsigned
dissect_coinbasederivatives_ordersapi_new_order_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_limit_price_v13(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_quantity(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_side(tvb, pinfo, tree, offset);

    return offset;
}

/* Replace Order Message V13 */
static unsigned
dissect_coinbasederivatives_ordersapi_replace_order_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_new_limit_price_v13(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_new_quantity(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_instrument_id(tvb, pinfo, tree, offset);

    return offset;
}

/* Stream Order Message */
static unsigned
dissect_coinbasederivatives_ordersapi_stream_order_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_last_processed_fill_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_limit_price_v13(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_quantity(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_side(tvb, pinfo, tree, offset);

    return offset;
}

/* Mass Cancel Order Message */
static unsigned
dissect_coinbasederivatives_ordersapi_mass_cancel_order_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_limit_price_v13(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_side(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_current_session_only(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_request_trading_lock(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Filled Message */
static unsigned
dissect_coinbasederivatives_ordersapi_order_filled_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_match_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_filled_vwap(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_total_filled(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_available_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_fill_price_v13(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_fill_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_is_aggressor(tvb, pinfo, tree, offset);

    return offset;
}

/* Spread Order Filled Message */
static unsigned
dissect_coinbasederivatives_ordersapi_spread_order_filled_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_timestamp(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_exec_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_match_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_client_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_order_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_filled_vwap(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_total_filled(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_available_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_fill_price_v13(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_leg_1_fill_price_v13(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_leg_2_fill_price_v13(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_fill_qty(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_instrument_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_is_aggressor(tvb, pinfo, tree, offset);

    return offset;
}

/* Event Resend Reject Message V13 */
static unsigned
dissect_coinbasederivatives_ordersapi_event_resend_reject_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_coinbasederivatives_ordersapi_correlation_id(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_resend_reject_reason(tvb, pinfo, tree, offset);
    offset = parse_coinbasederivatives_ordersapi_event_resend_reject_details_v15(tvb, pinfo, tree, offset);

    return offset;
}

/*
 * CoinbaseDerivatives OrdersApi Parse Trees, a dispatch per distinct branch definition
 */

static const value_string coinbasederivatives_ordersapi_messages[] = {
    { COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_SESSION, "Session Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_ORDERS_API, "Order Message" },
    { 0, NULL }
};

/* Payload: dispatch on schema_id */
static unsigned
dissect_coinbasederivatives_ordersapi_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id)
{
    switch (schema_id) {
    case COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_SESSION:
        return dissect_coinbasederivatives_ordersapi_session(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_ORDERS_API:
        return dissect_coinbasederivatives_ordersapi_order(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string coinbasederivatives_ordersapi_messages_v17[] = {
    { COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_SESSION, "Session Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_ORDERS_API, "Order Message" },
    { 0, NULL }
};

/* Payload: dispatch on schema_id */
static unsigned
dissect_coinbasederivatives_ordersapi_payload_v17(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id)
{
    switch (schema_id) {
    case COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_SESSION:
        return dissect_coinbasederivatives_ordersapi_session_v17(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_ORDERS_API:
        return dissect_coinbasederivatives_ordersapi_order_v17(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string coinbasederivatives_ordersapi_messages_v16[] = {
    { COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_SESSION, "Session Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_ORDERS_API, "Order Message" },
    { 0, NULL }
};

/* Payload: dispatch on schema_id */
static unsigned
dissect_coinbasederivatives_ordersapi_payload_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id)
{
    switch (schema_id) {
    case COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_SESSION:
        return dissect_coinbasederivatives_ordersapi_session_v17(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_ORDERS_API:
        return dissect_coinbasederivatives_ordersapi_order_v16(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string coinbasederivatives_ordersapi_messages_v15[] = {
    { COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_SESSION, "Session Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_ORDERS_API, "Order Message" },
    { 0, NULL }
};

/* Payload: dispatch on schema_id */
static unsigned
dissect_coinbasederivatives_ordersapi_payload_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id)
{
    switch (schema_id) {
    case COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_SESSION:
        return dissect_coinbasederivatives_ordersapi_session_v17(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_ORDERS_API:
        return dissect_coinbasederivatives_ordersapi_order_v15(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string coinbasederivatives_ordersapi_messages_v14[] = {
    { COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_SESSION, "Session Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_ORDERS_API, "Order Message" },
    { 0, NULL }
};

/* Payload: dispatch on schema_id */
static unsigned
dissect_coinbasederivatives_ordersapi_payload_v14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id)
{
    switch (schema_id) {
    case COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_SESSION:
        return dissect_coinbasederivatives_ordersapi_session_v17(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_ORDERS_API:
        return dissect_coinbasederivatives_ordersapi_order_v14(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string coinbasederivatives_ordersapi_messages_v13[] = {
    { COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_SESSION, "Session Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_ORDERS_API, "Order Message" },
    { 0, NULL }
};

/* Payload: dispatch on schema_id */
static unsigned
dissect_coinbasederivatives_ordersapi_payload_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id)
{
    switch (schema_id) {
    case COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_SESSION:
        return dissect_coinbasederivatives_ordersapi_session_v17(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_ORDERS_API:
        return dissect_coinbasederivatives_ordersapi_order_v13(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string coinbasederivatives_ordersapi_session_payload_messages[] = {
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_LOGON, "Logon Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_LOGON_CONF, "Logon Conf Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_LOGOUT, "Logout Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_LOGGED_OUT, "Logged Out Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_HEARTBEAT, "Heartbeat Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_TEST_REQUEST, "Test Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_RESEND_REQUEST, "Resend Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_GAP_FILL, "Gap Fill Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REJECT, "Reject Message" },
    { 0, NULL }
};

/* Session Payload: dispatch on template_id */
static unsigned
dissect_coinbasederivatives_ordersapi_session_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    proto_item *labelled = (proto_item *)p_get_proto_data(pinfo->pool, pinfo, proto_coinbasederivatives_ordersapi, 0);

    if (labelled != NULL) {
        proto_item_set_text(labelled, "%s", val_to_str(pinfo->pool, template_id, coinbasederivatives_ordersapi_session_payload_messages, "Unknown (%u)"));
    }

    switch (template_id) {
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_LOGON:
        return dissect_coinbasederivatives_ordersapi_logon(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_LOGON_CONF:
        return dissect_coinbasederivatives_ordersapi_logon_conf(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_LOGOUT:
        return dissect_coinbasederivatives_ordersapi_logout(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_LOGGED_OUT:
        return dissect_coinbasederivatives_ordersapi_logged_out(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_HEARTBEAT:
        return dissect_coinbasederivatives_ordersapi_heartbeat(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_TEST_REQUEST:
        return dissect_coinbasederivatives_ordersapi_test_request(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_RESEND_REQUEST:
        return dissect_coinbasederivatives_ordersapi_resend_request(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_GAP_FILL:
        return dissect_coinbasederivatives_ordersapi_gap_fill(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REJECT:
        return dissect_coinbasederivatives_ordersapi_reject(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string coinbasederivatives_ordersapi_session_payload_messages_v17[] = {
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_LOGON, "Logon Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_LOGON_CONF, "Logon Conf Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_LOGOUT, "Logout Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_LOGGED_OUT, "Logged Out Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_HEARTBEAT, "Heartbeat Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_TEST_REQUEST, "Test Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_RESEND_REQUEST, "Resend Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_GAP_FILL, "Gap Fill Message" },
    { 0, NULL }
};

/* Session Payload: dispatch on template_id */
static unsigned
dissect_coinbasederivatives_ordersapi_session_payload_v17(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    proto_item *labelled = (proto_item *)p_get_proto_data(pinfo->pool, pinfo, proto_coinbasederivatives_ordersapi, 0);

    if (labelled != NULL) {
        proto_item_set_text(labelled, "%s", val_to_str(pinfo->pool, template_id, coinbasederivatives_ordersapi_session_payload_messages_v17, "Unknown (%u)"));
    }

    switch (template_id) {
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_LOGON:
        return dissect_coinbasederivatives_ordersapi_logon(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_LOGON_CONF:
        return dissect_coinbasederivatives_ordersapi_logon_conf(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_LOGOUT:
        return dissect_coinbasederivatives_ordersapi_logout(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_LOGGED_OUT:
        return dissect_coinbasederivatives_ordersapi_logged_out(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_HEARTBEAT:
        return dissect_coinbasederivatives_ordersapi_heartbeat(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_TEST_REQUEST:
        return dissect_coinbasederivatives_ordersapi_test_request(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_RESEND_REQUEST:
        return dissect_coinbasederivatives_ordersapi_resend_request(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_GAP_FILL:
        return dissect_coinbasederivatives_ordersapi_gap_fill(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string coinbasederivatives_ordersapi_order_payload_messages[] = {
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_RESEND_REQUEST, "Ping Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_GAP_FILL, "Pong Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO_REQUEST, "Instrument Info Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO, "Instrument Info Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACCOUNT, "Set Account Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_TRADER, "Set Trader Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACK, "Set Ack Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_NEW_ORDER, "New Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_NEW_IOC_ORDER, "New Ioc Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REJECT, "Order Entered Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REPLACE_ORDER, "Replace Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_OBSOLETE_STREAM_ORDER, "Obsolete Stream Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REJECT, "Order Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REPLACED, "Order Replaced Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER, "Cancel Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_CANCELED, "Order Canceled Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT, "Cancel Order Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER, "Mass Cancel Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_ACK, "Mass Cancel Order Ack Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_REJECT, "Mass Cancel Order Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING, "Unlock Trading Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_ACK, "Unlock Trading Ack Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_REJECT, "Unlock Trading Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED, "Order Filled Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SPREAD_ORDER_FILLED, "Spread Order Filled Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID_REQUEST, "Last Exec Id Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID, "Last Exec Id Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REQUEST, "Event Resend Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_COMPLETE, "Event Resend Complete Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REJECT, "Event Resend Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_RESET_OPTIONS_FILL_PROTECTION, "Reset Options Fill Protection Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_RESET_OPTIONS_FILL_PROTECTION_ACK, "Reset Options Fill Protection Ack Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_RESET_OPTIONS_FILL_PROTECTION_REJECT, "Reset Options Fill Protection Reject Message" },
    { 0, NULL }
};

/* Order Payload: dispatch on template_id */
static unsigned
dissect_coinbasederivatives_ordersapi_order_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    proto_item *labelled = (proto_item *)p_get_proto_data(pinfo->pool, pinfo, proto_coinbasederivatives_ordersapi, 0);

    if (labelled != NULL) {
        proto_item_set_text(labelled, "%s", val_to_str(pinfo->pool, template_id, coinbasederivatives_ordersapi_order_payload_messages, "Unknown (%u)"));
    }

    switch (template_id) {
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_RESEND_REQUEST:
        return dissect_coinbasederivatives_ordersapi_ping(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_GAP_FILL:
        return dissect_coinbasederivatives_ordersapi_pong(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO_REQUEST:
        return dissect_coinbasederivatives_ordersapi_instrument_info_request(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO:
        return dissect_coinbasederivatives_ordersapi_instrument_info(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACCOUNT:
        return dissect_coinbasederivatives_ordersapi_set_account(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_TRADER:
        return dissect_coinbasederivatives_ordersapi_set_trader(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACK:
        return dissect_coinbasederivatives_ordersapi_set_ack(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_NEW_ORDER:
        return dissect_coinbasederivatives_ordersapi_new_order(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_NEW_IOC_ORDER:
        return dissect_coinbasederivatives_ordersapi_new_ioc_order(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REJECT:
        return dissect_coinbasederivatives_ordersapi_order_entered(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REPLACE_ORDER:
        return dissect_coinbasederivatives_ordersapi_replace_order(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_OBSOLETE_STREAM_ORDER:
        return dissect_coinbasederivatives_ordersapi_obsolete_stream_order(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REJECT:
        return dissect_coinbasederivatives_ordersapi_order_reject(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REPLACED:
        return dissect_coinbasederivatives_ordersapi_order_replaced(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER:
        return dissect_coinbasederivatives_ordersapi_cancel_order(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_CANCELED:
        return dissect_coinbasederivatives_ordersapi_order_canceled(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT:
        return dissect_coinbasederivatives_ordersapi_cancel_order_reject(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER:
        return dissect_coinbasederivatives_ordersapi_mass_cancel_order(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_ACK:
        return dissect_coinbasederivatives_ordersapi_mass_cancel_order_ack(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_REJECT:
        return dissect_coinbasederivatives_ordersapi_mass_cancel_order_reject(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING:
        return dissect_coinbasederivatives_ordersapi_unlock_trading(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_ACK:
        return dissect_coinbasederivatives_ordersapi_unlock_trading_ack(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_REJECT:
        return dissect_coinbasederivatives_ordersapi_unlock_trading_reject(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED:
        return dissect_coinbasederivatives_ordersapi_order_filled(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SPREAD_ORDER_FILLED:
        return dissect_coinbasederivatives_ordersapi_spread_order_filled(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID_REQUEST:
        return dissect_coinbasederivatives_ordersapi_last_exec_id_request(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID:
        return dissect_coinbasederivatives_ordersapi_last_exec_id(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REQUEST:
        return dissect_coinbasederivatives_ordersapi_event_resend_request(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_COMPLETE:
        return dissect_coinbasederivatives_ordersapi_event_resend_complete(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REJECT:
        return dissect_coinbasederivatives_ordersapi_event_resend_reject(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_RESET_OPTIONS_FILL_PROTECTION:
        return dissect_coinbasederivatives_ordersapi_reset_options_fill_protection(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_RESET_OPTIONS_FILL_PROTECTION_ACK:
        return dissect_coinbasederivatives_ordersapi_reset_options_fill_protection_ack(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_RESET_OPTIONS_FILL_PROTECTION_REJECT:
        return dissect_coinbasederivatives_ordersapi_reset_options_fill_protection_reject(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string coinbasederivatives_ordersapi_order_payload_messages_v17[] = {
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_RESEND_REQUEST, "Ping Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_GAP_FILL, "Pong Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO_REQUEST, "Instrument Info Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO, "Instrument Info Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACCOUNT, "Set Account Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_TRADER, "Set Trader Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACK, "Set Ack Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_NEW_ORDER, "New Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_NEW_IOC_ORDER, "New Ioc Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REJECT, "Order Entered Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REPLACE_ORDER, "Replace Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_OBSOLETE_STREAM_ORDER, "Obsolete Stream Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REJECT, "Order Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REPLACED, "Order Replaced Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER, "Cancel Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_CANCELED, "Order Canceled Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT, "Cancel Order Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER, "Mass Cancel Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_ACK, "Mass Cancel Order Ack Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_REJECT, "Mass Cancel Order Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING, "Unlock Trading Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_ACK, "Unlock Trading Ack Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_REJECT, "Unlock Trading Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED, "Order Filled Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SPREAD_ORDER_FILLED, "Spread Order Filled Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID_REQUEST, "Last Exec Id Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID, "Last Exec Id Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REQUEST, "Event Resend Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_COMPLETE, "Event Resend Complete Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REJECT, "Event Resend Reject Message" },
    { 0, NULL }
};

/* Order Payload: dispatch on template_id */
static unsigned
dissect_coinbasederivatives_ordersapi_order_payload_v17(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    proto_item *labelled = (proto_item *)p_get_proto_data(pinfo->pool, pinfo, proto_coinbasederivatives_ordersapi, 0);

    if (labelled != NULL) {
        proto_item_set_text(labelled, "%s", val_to_str(pinfo->pool, template_id, coinbasederivatives_ordersapi_order_payload_messages_v17, "Unknown (%u)"));
    }

    switch (template_id) {
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_RESEND_REQUEST:
        return dissect_coinbasederivatives_ordersapi_ping(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_GAP_FILL:
        return dissect_coinbasederivatives_ordersapi_pong(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO_REQUEST:
        return dissect_coinbasederivatives_ordersapi_instrument_info_request(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO:
        return dissect_coinbasederivatives_ordersapi_instrument_info(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACCOUNT:
        return dissect_coinbasederivatives_ordersapi_set_account(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_TRADER:
        return dissect_coinbasederivatives_ordersapi_set_trader(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACK:
        return dissect_coinbasederivatives_ordersapi_set_ack(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_NEW_ORDER:
        return dissect_coinbasederivatives_ordersapi_new_order(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_NEW_IOC_ORDER:
        return dissect_coinbasederivatives_ordersapi_new_ioc_order(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REJECT:
        return dissect_coinbasederivatives_ordersapi_order_entered(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REPLACE_ORDER:
        return dissect_coinbasederivatives_ordersapi_replace_order(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_OBSOLETE_STREAM_ORDER:
        return dissect_coinbasederivatives_ordersapi_obsolete_stream_order(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REJECT:
        return dissect_coinbasederivatives_ordersapi_order_reject(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REPLACED:
        return dissect_coinbasederivatives_ordersapi_order_replaced(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER:
        return dissect_coinbasederivatives_ordersapi_cancel_order(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_CANCELED:
        return dissect_coinbasederivatives_ordersapi_order_canceled(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT:
        return dissect_coinbasederivatives_ordersapi_cancel_order_reject(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER:
        return dissect_coinbasederivatives_ordersapi_mass_cancel_order(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_ACK:
        return dissect_coinbasederivatives_ordersapi_mass_cancel_order_ack(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_REJECT:
        return dissect_coinbasederivatives_ordersapi_mass_cancel_order_reject(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING:
        return dissect_coinbasederivatives_ordersapi_unlock_trading(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_ACK:
        return dissect_coinbasederivatives_ordersapi_unlock_trading_ack(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_REJECT:
        return dissect_coinbasederivatives_ordersapi_unlock_trading_reject(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED:
        return dissect_coinbasederivatives_ordersapi_order_filled(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SPREAD_ORDER_FILLED:
        return dissect_coinbasederivatives_ordersapi_spread_order_filled(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID_REQUEST:
        return dissect_coinbasederivatives_ordersapi_last_exec_id_request(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID:
        return dissect_coinbasederivatives_ordersapi_last_exec_id(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REQUEST:
        return dissect_coinbasederivatives_ordersapi_event_resend_request(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_COMPLETE:
        return dissect_coinbasederivatives_ordersapi_event_resend_complete(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REJECT:
        return dissect_coinbasederivatives_ordersapi_event_resend_reject(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string coinbasederivatives_ordersapi_order_payload_messages_v16[] = {
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_RESEND_REQUEST, "Ping Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_GAP_FILL, "Pong Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO_REQUEST, "Instrument Info Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO, "Instrument Info Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACCOUNT, "Set Account Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_TRADER, "Set Trader Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACK, "Set Ack Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_NEW_ORDER, "New Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_NEW_IOC_ORDER, "New Ioc Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REJECT, "Order Entered Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REPLACE_ORDER, "Replace Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_OBSOLETE_STREAM_ORDER, "Obsolete Stream Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REJECT, "Order Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REPLACED, "Order Replaced Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER, "Cancel Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_CANCELED, "Order Canceled Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT, "Cancel Order Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER, "Mass Cancel Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_ACK, "Mass Cancel Order Ack Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_REJECT, "Mass Cancel Order Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING, "Unlock Trading Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_ACK, "Unlock Trading Ack Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_REJECT, "Unlock Trading Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED, "Order Filled Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SPREAD_ORDER_FILLED, "Spread Order Filled Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID_REQUEST, "Last Exec Id Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID, "Last Exec Id Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REQUEST, "Event Resend Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_COMPLETE, "Event Resend Complete Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REJECT, "Event Resend Reject Message" },
    { 0, NULL }
};

/* Order Payload: dispatch on template_id */
static unsigned
dissect_coinbasederivatives_ordersapi_order_payload_v16(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    proto_item *labelled = (proto_item *)p_get_proto_data(pinfo->pool, pinfo, proto_coinbasederivatives_ordersapi, 0);

    if (labelled != NULL) {
        proto_item_set_text(labelled, "%s", val_to_str(pinfo->pool, template_id, coinbasederivatives_ordersapi_order_payload_messages_v16, "Unknown (%u)"));
    }

    switch (template_id) {
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_RESEND_REQUEST:
        return dissect_coinbasederivatives_ordersapi_ping(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_GAP_FILL:
        return dissect_coinbasederivatives_ordersapi_pong(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO_REQUEST:
        return dissect_coinbasederivatives_ordersapi_instrument_info_request(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO:
        return dissect_coinbasederivatives_ordersapi_instrument_info(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACCOUNT:
        return dissect_coinbasederivatives_ordersapi_set_account(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_TRADER:
        return dissect_coinbasederivatives_ordersapi_set_trader(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACK:
        return dissect_coinbasederivatives_ordersapi_set_ack(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_NEW_ORDER:
        return dissect_coinbasederivatives_ordersapi_new_order_v16(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_NEW_IOC_ORDER:
        return dissect_coinbasederivatives_ordersapi_new_ioc_order(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REJECT:
        return dissect_coinbasederivatives_ordersapi_order_entered(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REPLACE_ORDER:
        return dissect_coinbasederivatives_ordersapi_replace_order(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_OBSOLETE_STREAM_ORDER:
        return dissect_coinbasederivatives_ordersapi_obsolete_stream_order(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REJECT:
        return dissect_coinbasederivatives_ordersapi_order_reject(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REPLACED:
        return dissect_coinbasederivatives_ordersapi_order_replaced(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER:
        return dissect_coinbasederivatives_ordersapi_cancel_order(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_CANCELED:
        return dissect_coinbasederivatives_ordersapi_order_canceled(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT:
        return dissect_coinbasederivatives_ordersapi_cancel_order_reject(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER:
        return dissect_coinbasederivatives_ordersapi_mass_cancel_order(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_ACK:
        return dissect_coinbasederivatives_ordersapi_mass_cancel_order_ack(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_REJECT:
        return dissect_coinbasederivatives_ordersapi_mass_cancel_order_reject(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING:
        return dissect_coinbasederivatives_ordersapi_unlock_trading(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_ACK:
        return dissect_coinbasederivatives_ordersapi_unlock_trading_ack(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_REJECT:
        return dissect_coinbasederivatives_ordersapi_unlock_trading_reject(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED:
        return dissect_coinbasederivatives_ordersapi_order_filled(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SPREAD_ORDER_FILLED:
        return dissect_coinbasederivatives_ordersapi_spread_order_filled(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID_REQUEST:
        return dissect_coinbasederivatives_ordersapi_last_exec_id_request(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID:
        return dissect_coinbasederivatives_ordersapi_last_exec_id(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REQUEST:
        return dissect_coinbasederivatives_ordersapi_event_resend_request(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_COMPLETE:
        return dissect_coinbasederivatives_ordersapi_event_resend_complete(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REJECT:
        return dissect_coinbasederivatives_ordersapi_event_resend_reject(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string coinbasederivatives_ordersapi_order_payload_messages_v15[] = {
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_RESEND_REQUEST, "Ping Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_GAP_FILL, "Pong Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO_REQUEST, "Instrument Info Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO, "Instrument Info Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACCOUNT, "Set Account Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_TRADER, "Set Trader Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACK, "Set Ack Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_NEW_ORDER, "New Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REJECT, "Order Entered Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REPLACE_ORDER, "Replace Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_OBSOLETE_STREAM_ORDER, "Stream Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REJECT, "Order Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REPLACED, "Order Replaced Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER, "Cancel Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_CANCELED, "Order Canceled Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT, "Cancel Order Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER, "Mass Cancel Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_ACK, "Mass Cancel Order Ack Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_REJECT, "Mass Cancel Order Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING, "Unlock Trading Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_ACK, "Unlock Trading Ack Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_REJECT, "Unlock Trading Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED, "Order Filled Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SPREAD_ORDER_FILLED, "Spread Order Filled Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID_REQUEST, "Last Exec Id Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID, "Last Exec Id Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REQUEST, "Event Resend Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_COMPLETE, "Event Resend Complete Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REJECT, "Event Resend Reject Message" },
    { 0, NULL }
};

/* Order Payload: dispatch on template_id */
static unsigned
dissect_coinbasederivatives_ordersapi_order_payload_v15(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    proto_item *labelled = (proto_item *)p_get_proto_data(pinfo->pool, pinfo, proto_coinbasederivatives_ordersapi, 0);

    if (labelled != NULL) {
        proto_item_set_text(labelled, "%s", val_to_str(pinfo->pool, template_id, coinbasederivatives_ordersapi_order_payload_messages_v15, "Unknown (%u)"));
    }

    switch (template_id) {
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_RESEND_REQUEST:
        return dissect_coinbasederivatives_ordersapi_ping(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_GAP_FILL:
        return dissect_coinbasederivatives_ordersapi_pong(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO_REQUEST:
        return dissect_coinbasederivatives_ordersapi_instrument_info_request(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO:
        return dissect_coinbasederivatives_ordersapi_instrument_info(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACCOUNT:
        return dissect_coinbasederivatives_ordersapi_set_account(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_TRADER:
        return dissect_coinbasederivatives_ordersapi_set_trader(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACK:
        return dissect_coinbasederivatives_ordersapi_set_ack(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_NEW_ORDER:
        return dissect_coinbasederivatives_ordersapi_new_order_v15(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REJECT:
        return dissect_coinbasederivatives_ordersapi_order_entered(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REPLACE_ORDER:
        return dissect_coinbasederivatives_ordersapi_replace_order_v15(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_OBSOLETE_STREAM_ORDER:
        return dissect_coinbasederivatives_ordersapi_stream_order(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REJECT:
        return dissect_coinbasederivatives_ordersapi_order_reject(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REPLACED:
        return dissect_coinbasederivatives_ordersapi_order_replaced(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER:
        return dissect_coinbasederivatives_ordersapi_cancel_order(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_CANCELED:
        return dissect_coinbasederivatives_ordersapi_order_canceled(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT:
        return dissect_coinbasederivatives_ordersapi_cancel_order_reject(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER:
        return dissect_coinbasederivatives_ordersapi_mass_cancel_order(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_ACK:
        return dissect_coinbasederivatives_ordersapi_mass_cancel_order_ack(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_REJECT:
        return dissect_coinbasederivatives_ordersapi_mass_cancel_order_reject(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING:
        return dissect_coinbasederivatives_ordersapi_unlock_trading(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_ACK:
        return dissect_coinbasederivatives_ordersapi_unlock_trading_ack(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_REJECT:
        return dissect_coinbasederivatives_ordersapi_unlock_trading_reject(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED:
        return dissect_coinbasederivatives_ordersapi_order_filled(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SPREAD_ORDER_FILLED:
        return dissect_coinbasederivatives_ordersapi_spread_order_filled(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID_REQUEST:
        return dissect_coinbasederivatives_ordersapi_last_exec_id_request(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID:
        return dissect_coinbasederivatives_ordersapi_last_exec_id(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REQUEST:
        return dissect_coinbasederivatives_ordersapi_event_resend_request(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_COMPLETE:
        return dissect_coinbasederivatives_ordersapi_event_resend_complete(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REJECT:
        return dissect_coinbasederivatives_ordersapi_event_resend_reject_v15(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string coinbasederivatives_ordersapi_order_payload_messages_v14[] = {
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_RESEND_REQUEST, "Ping Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_GAP_FILL, "Pong Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO_REQUEST, "Instrument Info Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO, "Instrument Info Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACCOUNT, "Set Account Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_TRADER, "Set Trader Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACK, "Set Ack Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_NEW_ORDER, "New Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REJECT, "Order Entered Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REPLACE_ORDER, "Replace Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_OBSOLETE_STREAM_ORDER, "Stream Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REJECT, "Order Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REPLACED, "Order Replaced Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER, "Cancel Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_CANCELED, "Order Canceled Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT, "Cancel Order Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER, "Mass Cancel Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_ACK, "Mass Cancel Order Ack Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_REJECT, "Mass Cancel Order Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING, "Unlock Trading Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_ACK, "Unlock Trading Ack Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_REJECT, "Unlock Trading Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED, "Order Filled Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SPREAD_ORDER_FILLED, "Spread Order Filled Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID_REQUEST, "Last Exec Id Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID, "Last Exec Id Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REQUEST, "Event Resend Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_COMPLETE, "Event Resend Complete Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REJECT, "Event Resend Reject Message" },
    { 0, NULL }
};

/* Order Payload: dispatch on template_id */
static unsigned
dissect_coinbasederivatives_ordersapi_order_payload_v14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    proto_item *labelled = (proto_item *)p_get_proto_data(pinfo->pool, pinfo, proto_coinbasederivatives_ordersapi, 0);

    if (labelled != NULL) {
        proto_item_set_text(labelled, "%s", val_to_str(pinfo->pool, template_id, coinbasederivatives_ordersapi_order_payload_messages_v14, "Unknown (%u)"));
    }

    switch (template_id) {
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_RESEND_REQUEST:
        return dissect_coinbasederivatives_ordersapi_ping(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_GAP_FILL:
        return dissect_coinbasederivatives_ordersapi_pong(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO_REQUEST:
        return dissect_coinbasederivatives_ordersapi_instrument_info_request(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO:
        return dissect_coinbasederivatives_ordersapi_instrument_info(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACCOUNT:
        return dissect_coinbasederivatives_ordersapi_set_account(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_TRADER:
        return dissect_coinbasederivatives_ordersapi_set_trader(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACK:
        return dissect_coinbasederivatives_ordersapi_set_ack(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_NEW_ORDER:
        return dissect_coinbasederivatives_ordersapi_new_order_v14(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REJECT:
        return dissect_coinbasederivatives_ordersapi_order_entered(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REPLACE_ORDER:
        return dissect_coinbasederivatives_ordersapi_replace_order_v14(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_OBSOLETE_STREAM_ORDER:
        return dissect_coinbasederivatives_ordersapi_stream_order(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REJECT:
        return dissect_coinbasederivatives_ordersapi_order_reject(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REPLACED:
        return dissect_coinbasederivatives_ordersapi_order_replaced(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER:
        return dissect_coinbasederivatives_ordersapi_cancel_order(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_CANCELED:
        return dissect_coinbasederivatives_ordersapi_order_canceled(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT:
        return dissect_coinbasederivatives_ordersapi_cancel_order_reject(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER:
        return dissect_coinbasederivatives_ordersapi_mass_cancel_order(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_ACK:
        return dissect_coinbasederivatives_ordersapi_mass_cancel_order_ack(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_REJECT:
        return dissect_coinbasederivatives_ordersapi_mass_cancel_order_reject(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING:
        return dissect_coinbasederivatives_ordersapi_unlock_trading(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_ACK:
        return dissect_coinbasederivatives_ordersapi_unlock_trading_ack(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_REJECT:
        return dissect_coinbasederivatives_ordersapi_unlock_trading_reject(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED:
        return dissect_coinbasederivatives_ordersapi_order_filled(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SPREAD_ORDER_FILLED:
        return dissect_coinbasederivatives_ordersapi_spread_order_filled(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID_REQUEST:
        return dissect_coinbasederivatives_ordersapi_last_exec_id_request(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID:
        return dissect_coinbasederivatives_ordersapi_last_exec_id(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REQUEST:
        return dissect_coinbasederivatives_ordersapi_event_resend_request(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_COMPLETE:
        return dissect_coinbasederivatives_ordersapi_event_resend_complete(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REJECT:
        return dissect_coinbasederivatives_ordersapi_event_resend_reject_v14(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string coinbasederivatives_ordersapi_order_payload_messages_v13[] = {
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_RESEND_REQUEST, "Ping Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_GAP_FILL, "Pong Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO_REQUEST, "Instrument Info Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO, "Instrument Info Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACCOUNT, "Set Account Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_TRADER, "Set Trader Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACK, "Set Ack Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_NEW_ORDER, "New Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REJECT, "Order Entered Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REPLACE_ORDER, "Replace Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_OBSOLETE_STREAM_ORDER, "Stream Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REJECT, "Order Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REPLACED, "Order Replaced Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER, "Cancel Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_CANCELED, "Order Canceled Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT, "Cancel Order Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER, "Mass Cancel Order Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_ACK, "Mass Cancel Order Ack Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_REJECT, "Mass Cancel Order Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING, "Unlock Trading Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_ACK, "Unlock Trading Ack Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_REJECT, "Unlock Trading Reject Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED, "Order Filled Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SPREAD_ORDER_FILLED, "Spread Order Filled Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID_REQUEST, "Last Exec Id Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID, "Last Exec Id Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REQUEST, "Event Resend Request Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_COMPLETE, "Event Resend Complete Message" },
    { COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REJECT, "Event Resend Reject Message" },
    { 0, NULL }
};

/* Order Payload: dispatch on template_id */
static unsigned
dissect_coinbasederivatives_ordersapi_order_payload_v13(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t template_id)
{
    proto_item *labelled = (proto_item *)p_get_proto_data(pinfo->pool, pinfo, proto_coinbasederivatives_ordersapi, 0);

    if (labelled != NULL) {
        proto_item_set_text(labelled, "%s", val_to_str(pinfo->pool, template_id, coinbasederivatives_ordersapi_order_payload_messages_v13, "Unknown (%u)"));
    }

    switch (template_id) {
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_RESEND_REQUEST:
        return dissect_coinbasederivatives_ordersapi_ping(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SESSION_GAP_FILL:
        return dissect_coinbasederivatives_ordersapi_pong(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO_REQUEST:
        return dissect_coinbasederivatives_ordersapi_instrument_info_request(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_INSTRUMENT_INFO:
        return dissect_coinbasederivatives_ordersapi_instrument_info(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACCOUNT:
        return dissect_coinbasederivatives_ordersapi_set_account(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_TRADER:
        return dissect_coinbasederivatives_ordersapi_set_trader(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SET_ACK:
        return dissect_coinbasederivatives_ordersapi_set_ack(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_NEW_ORDER:
        return dissect_coinbasederivatives_ordersapi_new_order_v13(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REJECT:
        return dissect_coinbasederivatives_ordersapi_order_entered(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_REPLACE_ORDER:
        return dissect_coinbasederivatives_ordersapi_replace_order_v13(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_OBSOLETE_STREAM_ORDER:
        return dissect_coinbasederivatives_ordersapi_stream_order_v13(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REJECT:
        return dissect_coinbasederivatives_ordersapi_order_reject(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_REPLACED:
        return dissect_coinbasederivatives_ordersapi_order_replaced(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER:
        return dissect_coinbasederivatives_ordersapi_cancel_order(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_CANCELED:
        return dissect_coinbasederivatives_ordersapi_order_canceled(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_CANCEL_ORDER_REJECT:
        return dissect_coinbasederivatives_ordersapi_cancel_order_reject(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER:
        return dissect_coinbasederivatives_ordersapi_mass_cancel_order_v13(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_ACK:
        return dissect_coinbasederivatives_ordersapi_mass_cancel_order_ack(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_MASS_CANCEL_ORDER_REJECT:
        return dissect_coinbasederivatives_ordersapi_mass_cancel_order_reject(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING:
        return dissect_coinbasederivatives_ordersapi_unlock_trading(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_ACK:
        return dissect_coinbasederivatives_ordersapi_unlock_trading_ack(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_UNLOCK_TRADING_REJECT:
        return dissect_coinbasederivatives_ordersapi_unlock_trading_reject(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_ORDER_FILLED:
        return dissect_coinbasederivatives_ordersapi_order_filled_v13(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_SPREAD_ORDER_FILLED:
        return dissect_coinbasederivatives_ordersapi_spread_order_filled_v13(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID_REQUEST:
        return dissect_coinbasederivatives_ordersapi_last_exec_id_request(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_LAST_EXEC_ID:
        return dissect_coinbasederivatives_ordersapi_last_exec_id(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REQUEST:
        return dissect_coinbasederivatives_ordersapi_event_resend_request(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_COMPLETE:
        return dissect_coinbasederivatives_ordersapi_event_resend_complete(tvb, pinfo, tree, offset);
    case COINBASEDERIVATIVES_ORDERSAPI_TEMPLATE_ID_EVENT_RESEND_REJECT:
        return dissect_coinbasederivatives_ordersapi_event_resend_reject_v13(tvb, pinfo, tree, offset);
    }

    return offset;
}

/* Show preference of the dispatched message */
static bool
coinbasederivatives_ordersapi_show(uint32_t schema_id)
{
    switch (schema_id) {
    case COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_SESSION:
        return coinbasederivatives_ordersapi_show_schema_messages;
    case COINBASEDERIVATIVES_ORDERSAPI_SCHEMA_ID_ORDERS_API:
        return coinbasederivatives_ordersapi_show_schema_messages;
    }

    return true;
}

typedef struct coinbasederivatives_ordersapi_parse coinbasederivatives_ordersapi_parse;

struct coinbasederivatives_ordersapi_parse {
    const value_string *messages;
    unsigned (*dissect)(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t schema_id);
};

static const coinbasederivatives_ordersapi_parse coinbasederivatives_ordersapi_parse_v18 = { coinbasederivatives_ordersapi_messages, dissect_coinbasederivatives_ordersapi_payload };
static const coinbasederivatives_ordersapi_parse coinbasederivatives_ordersapi_parse_v17 = { coinbasederivatives_ordersapi_messages_v17, dissect_coinbasederivatives_ordersapi_payload_v17 };
static const coinbasederivatives_ordersapi_parse coinbasederivatives_ordersapi_parse_v16 = { coinbasederivatives_ordersapi_messages_v16, dissect_coinbasederivatives_ordersapi_payload_v16 };
static const coinbasederivatives_ordersapi_parse coinbasederivatives_ordersapi_parse_v15 = { coinbasederivatives_ordersapi_messages_v15, dissect_coinbasederivatives_ordersapi_payload_v15 };
static const coinbasederivatives_ordersapi_parse coinbasederivatives_ordersapi_parse_v14 = { coinbasederivatives_ordersapi_messages_v14, dissect_coinbasederivatives_ordersapi_payload_v14 };
static const coinbasederivatives_ordersapi_parse coinbasederivatives_ordersapi_parse_v13 = { coinbasederivatives_ordersapi_messages_v13, dissect_coinbasederivatives_ordersapi_payload_v13 };

/* Parse tree of the selected version */
static const coinbasederivatives_ordersapi_parse *
coinbasederivatives_ordersapi_parse_for(int version)
{
    switch (version) {
    case COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_7:
        return &coinbasederivatives_ordersapi_parse_v17;
    case COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_6:
        return &coinbasederivatives_ordersapi_parse_v16;
    case COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_5:
        return &coinbasederivatives_ordersapi_parse_v15;
    case COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_4:
        return &coinbasederivatives_ordersapi_parse_v14;
    case COINBASEDERIVATIVES_ORDERSAPI_VERSION_1_3:
        return &coinbasederivatives_ordersapi_parse_v13;
    default:
        return &coinbasederivatives_ordersapi_parse_v18;
    }
}

/* One length prefixed message, returns the consumed size */
static unsigned
dissect_coinbasederivatives_ordersapi_message(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const coinbasederivatives_ordersapi_parse *parse)
{
    uint32_t message_length = tvb_get_letohs(tvb, offset + 2);
    uint32_t schema_id = tvb_get_letohs(tvb, offset + 28);

    const char *name = val_to_str(pinfo->pool, schema_id, parse->messages, "Unknown (%u)");

    proto_item *labelled = NULL;

    proto_tree *message = tree;

    if (coinbasederivatives_ordersapi_show(schema_id)) {
        message = proto_tree_add_subtree(tree, tvb, offset, message_length, ett_coinbasederivatives_ordersapi_message, &labelled, name);
    }

    p_set_proto_data(pinfo->pool, pinfo, proto_coinbasederivatives_ordersapi, 0, labelled);

    unsigned position = offset;

    position = dissect_coinbasederivatives_ordersapi_message_header(tvb, pinfo, message, position);

    position = parse->dissect(tvb, pinfo, message, position, schema_id);

    /* Padding: Tcp sbe alignment padding */
    uint32_t padding = message_length - (uint32_t)(position - offset);

    if (padding > 0) {
        if (coinbasederivatives_ordersapi_show_padding) {
            proto_tree_add_item(message, hf_coinbasederivatives_ordersapi_padding, tvb, position, padding, ENC_NA);
        }
        position += padding;
    }

    /* The parsed fields must account for the declared length exactly */
    if (position != offset + message_length) {
        expert_add_info(pinfo, message, &ei_coinbasederivatives_ordersapi_length);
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
dissect_coinbasederivatives_ordersapi_messages(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const coinbasederivatives_ordersapi_parse *parse)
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

        offset += dissect_coinbasederivatives_ordersapi_message(tvb, pinfo, tree, offset, parse);
        messages++;
    }

    col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u SBE %s", messages, plurality(messages, "Message", "Messages"));

    return offset;
}

/* Packet: header then counted messages */
static int
dissect_coinbasederivatives_ordersapi(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    col_set_str(pinfo->cinfo, COL_PROTOCOL, "COINBASEDERIVATIVES/ORDERSAPI");
    col_clear(pinfo->cinfo, COL_INFO);

    proto_item *item = proto_tree_add_item(tree, proto_coinbasederivatives_ordersapi, tvb, 0, -1, ENC_NA);
    proto_tree *packet = proto_item_add_subtree(item, ett_coinbasederivatives_ordersapi);

    uint64_t seconds = (uint64_t)pinfo->abs_ts.secs;
    int declared = -1;

    if (tvb_captured_length(tvb) >= 32) {
        declared = (int)tvb_get_letohs(tvb, 30);
    }
    int version = coinbasederivatives_ordersapi_version(seconds, declared);

    proto_item_append_text(item, " %s", coinbasederivatives_ordersapi_version_name(version));

    const coinbasederivatives_ordersapi_parse *parse = coinbasederivatives_ordersapi_parse_for(version);
    unsigned position = 0;

    position = dissect_coinbasederivatives_ordersapi_messages(tvb, pinfo, packet, position, parse);

    return (int)position;
}

/* The fewest bytes any frame of the protocol holds, a header without messages */
#define COINBASEDERIVATIVES_ORDERSAPI_MINIMUM_SIZE 32

/* Protocol Id: Orders Api */
static bool
coinbasederivatives_ordersapi_heur_identifier(tvbuff_t *tvb)
{
    return tvb_get_uint8(tvb, 0) == 0xF1;
}

/* The first frame's declared length fits the stream */
static bool
coinbasederivatives_ordersapi_heur_frame(tvbuff_t *tvb)
{
    int frame = (int)(tvb_get_letohs(tvb, 2));

    return frame >= COINBASEDERIVATIVES_ORDERSAPI_HEADER_SIZE && frame <= (int)tvb_reported_length(tvb);
}

/* Does the frame pass every test of Packet? */
static bool
coinbasederivatives_ordersapi_heur_accepts(tvbuff_t *tvb, packet_info *pinfo _U_)
{
    if (!coinbasederivatives_ordersapi_heur_identifier(tvb)) {
        return false;
    }

    if (!coinbasederivatives_ordersapi_heur_frame(tvb)) {
        return false;
    }

    return true;
}

/* Recognize the protocol by content */
static bool
dissect_coinbasederivatives_ordersapi_heur(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    if (tvb_captured_length(tvb) < COINBASEDERIVATIVES_ORDERSAPI_MINIMUM_SIZE) {
        return false;
    }

    if (!coinbasederivatives_ordersapi_heur_accepts(tvb, pinfo)) {
        return false;
    }

    dissect_coinbasederivatives_ordersapi(tvb, pinfo, tree, data);

    return true;
}

/*
 * CoinbaseDerivatives OrdersApi Registration
 */

void
proto_register_coinbasederivatives_ordersapi(void)
{
    static hf_register_info hf[] = {

        /* Fields */
        { &hf_coinbasederivatives_ordersapi_account,
            { "Account",
              "coinbasederivatives.ordersapi.account",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Account, a zero padded ascii string",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_available_qty,
            { "Available Qty",
              "coinbasederivatives.ordersapi.availableqty",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "availableQty",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_begin_exec_id,
            { "Begin Exec Id",
              "coinbasederivatives.ordersapi.beginexecid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "beginExecId",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_block_length,
            { "Block Length",
              "coinbasederivatives.ordersapi.blocklength",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Length of the root of the message contained before repeating groups or variable-length fields",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_cancel_order_reject_details,
            { "Cancel Order Reject Details",
              "coinbasederivatives.ordersapi.cancelorderrejectdetails",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "details",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_cancel_order_reject_reason,
            { "Cancel Order Reject Reason",
              "coinbasederivatives.ordersapi.cancelorderrejectreason",
              FT_UINT8,
              BASE_DEC,
              VALS(coinbasederivatives_ordersapi_cancel_order_reject_reason_vals),
              0x0,
              "rejectReason",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_cancel_reason,
            { "Cancel Reason",
              "coinbasederivatives.ordersapi.cancelreason",
              FT_UINT8,
              BASE_DEC,
              VALS(coinbasederivatives_ordersapi_cancel_reason_vals),
              0x0,
              "cancelReason",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_canceled_count,
            { "Canceled Count",
              "coinbasederivatives.ordersapi.canceledcount",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "canceledCount",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_client_order_id,
            { "Client Order Id",
              "coinbasederivatives.ordersapi.clientorderid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "clientOrderId",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_correlation_id,
            { "Correlation Id",
              "coinbasederivatives.ordersapi.correlationid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "correlationId",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_current_session_only,
            { "Current Session Only",
              "coinbasederivatives.ordersapi.currentsessiononly",
              FT_INT8,
              BASE_DEC,
              VALS(coinbasederivatives_ordersapi_current_session_only_vals),
              0x0,
              "currentSessionOnly",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_data_length,
            { "Data Length",
              "coinbasederivatives.ordersapi.datalength",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_data_value,
            { "Data Value",
              "coinbasederivatives.ordersapi.datavalue",
              FT_BYTES,
              BASE_NONE,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_details,
            { "Details",
              "coinbasederivatives.ordersapi.details",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Logout details",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_end_exec_id,
            { "End Exec Id",
              "coinbasederivatives.ordersapi.endexecid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "endExecId",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_error_message,
            { "Error Message",
              "coinbasederivatives.ordersapi.errormessage",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "errorMessage",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_event_resend_reject_details,
            { "Event Resend Reject Details",
              "coinbasederivatives.ordersapi.eventresendrejectdetails",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "details",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_event_resend_reject_details_v15,
            { "Event Resend Reject Details",
              "coinbasederivatives.ordersapi.eventresendrejectdetails",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "details",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_exec_id,
            { "Exec Id",
              "coinbasederivatives.ordersapi.execid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "execId",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_fill_price,
            { "Fill Price",
              "coinbasederivatives.ordersapi.fillprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_ordersapi_format_decimal_9_64),
              0x0,
              "fillPrice",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_fill_price_v13,
            { "Fill Price",
              "coinbasederivatives.ordersapi.fillprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_ordersapi_format_decimal_9_64),
              0x0,
              "fillPrice",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_fill_qty,
            { "Fill Qty",
              "coinbasederivatives.ordersapi.fillqty",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "fillQty",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_filled_vwap,
            { "Filled Vwap",
              "coinbasederivatives.ordersapi.filledvwap",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_ordersapi_format_decimal_9_64),
              0x0,
              "filledVwap",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_from_sequence_number,
            { "From Sequence Number",
              "coinbasederivatives.ordersapi.fromsequencenumber",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "fromSequenceNumber",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_gap_fill_padding,
            { "Gap Fill Padding",
              "coinbasederivatives.ordersapi.gapfillpadding",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "padding",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_good_til_date,
            { "Good Til Date",
              "coinbasederivatives.ordersapi.goodtildate",
              FT_UINT16,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_ordersapi_format_nullable_uint32_0),
              0x0,
              "goodTilDate",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_heartbeat_interval_seconds,
            { "Heartbeat Interval Seconds",
              "coinbasederivatives.ordersapi.heartbeatintervalseconds",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "heartbeatIntervalSeconds",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_instrument_id,
            { "Instrument Id",
              "coinbasederivatives.ordersapi.instrumentid",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "instrumentId",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_instrument_status,
            { "Instrument Status",
              "coinbasederivatives.ordersapi.instrumentstatus",
              FT_UINT8,
              BASE_DEC,
              VALS(coinbasederivatives_ordersapi_instrument_status_vals),
              0x0,
              "status",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_is_aggressor,
            { "Is Aggressor",
              "coinbasederivatives.ordersapi.isaggressor",
              FT_INT8,
              BASE_DEC,
              VALS(coinbasederivatives_ordersapi_is_aggressor_vals),
              0x0,
              "isAggressor",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_is_last_message,
            { "Is Last Message",
              "coinbasederivatives.ordersapi.islastmessage",
              FT_INT8,
              BASE_DEC,
              VALS(coinbasederivatives_ordersapi_is_last_message_vals),
              0x0,
              "isLastMessage",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_last_exec_id,
            { "Last Exec Id",
              "coinbasederivatives.ordersapi.lastexecid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "lastExecId",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_last_processed_fill_id,
            { "Last Processed Fill Id",
              "coinbasederivatives.ordersapi.lastprocessedfillid",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_ordersapi_format_nullable_int64_minus9223372036854775808),
              0x0,
              "lastProcessedFillId",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_last_processed_seq_no,
            { "Last Processed Seq No",
              "coinbasederivatives.ordersapi.lastprocessedseqno",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Highest sequence number the sender has processed from the counterparty",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_leg_1_fill_price,
            { "Leg 1 Fill Price",
              "coinbasederivatives.ordersapi.leg1fillprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_ordersapi_format_decimal_9_64),
              0x0,
              "leg1FillPrice",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_leg_1_fill_price_v13,
            { "Leg 1 Fill Price",
              "coinbasederivatives.ordersapi.leg1fillprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_ordersapi_format_decimal_9_64),
              0x0,
              "leg1FillPrice",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_leg_2_fill_price,
            { "Leg 2 Fill Price",
              "coinbasederivatives.ordersapi.leg2fillprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_ordersapi_format_decimal_9_64),
              0x0,
              "leg2FillPrice",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_leg_2_fill_price_v13,
            { "Leg 2 Fill Price",
              "coinbasederivatives.ordersapi.leg2fillprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_ordersapi_format_decimal_9_64),
              0x0,
              "leg2FillPrice",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_limit_price,
            { "Limit Price",
              "coinbasederivatives.ordersapi.limitprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_ordersapi_format_decimal_9_64),
              0x0,
              "limitPrice",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_limit_price_v13,
            { "Limit Price",
              "coinbasederivatives.ordersapi.limitprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_ordersapi_format_decimal_9_64),
              0x0,
              "limitPrice",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_logout_reason,
            { "Logout Reason",
              "coinbasederivatives.ordersapi.logoutreason",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "reason",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_match_id,
            { "Match Id",
              "coinbasederivatives.ordersapi.matchid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "matchId",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_message_length,
            { "Message Length",
              "coinbasederivatives.ordersapi.messagelength",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Total message length in bytes including this header",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_min_qty,
            { "Min Qty",
              "coinbasederivatives.ordersapi.minqty",
              FT_INT32,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_ordersapi_format_nullable_int32_minus2147483648),
              0x0,
              "minQty",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_new_limit_price,
            { "New Limit Price",
              "coinbasederivatives.ordersapi.newlimitprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_ordersapi_format_decimal_9_64_nullable),
              0x0,
              "newLimitPrice",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_new_limit_price_v13,
            { "New Limit Price",
              "coinbasederivatives.ordersapi.newlimitprice",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_ordersapi_format_decimal_9_64_nullable),
              0x0,
              "newLimitPrice",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_new_order_padding,
            { "New Order Padding",
              "coinbasederivatives.ordersapi.neworderpadding",
              FT_INT8,
              BASE_DEC,
              NULL,
              0x0,
              "padding",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_new_quantity,
            { "New Quantity",
              "coinbasederivatives.ordersapi.newquantity",
              FT_INT32,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_ordersapi_format_nullable_int32_minus2147483648),
              0x0,
              "newQuantity",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_new_sequence_number,
            { "New Sequence Number",
              "coinbasederivatives.ordersapi.newsequencenumber",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "newSequenceNumber",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_num_users_affected,
            { "Num Users Affected",
              "coinbasederivatives.ordersapi.numusersaffected",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "numUsersAffected",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_only_current_session,
            { "Only Current Session",
              "coinbasederivatives.ordersapi.onlycurrentsession",
              FT_INT8,
              BASE_DEC,
              VALS(coinbasederivatives_ordersapi_only_current_session_vals),
              0x0,
              "onlyCurrentSession",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_order_id,
            { "Order Id",
              "coinbasederivatives.ordersapi.orderid",
              FT_INT64,
              BASE_DEC,
              NULL,
              0x0,
              "orderId",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_order_id_optional,
            { "Order Id Optional",
              "coinbasederivatives.ordersapi.orderidoptional",
              FT_INT64,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_ordersapi_format_nullable_int64_minus9223372036854775808),
              0x0,
              "orderId",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_order_reject_details,
            { "Order Reject Details",
              "coinbasederivatives.ordersapi.orderrejectdetails",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "details",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_order_reject_reason,
            { "Order Reject Reason",
              "coinbasederivatives.ordersapi.orderrejectreason",
              FT_UINT8,
              BASE_DEC,
              VALS(coinbasederivatives_ordersapi_order_reject_reason_vals),
              0x0,
              "rejectReason",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_padding,
            { "Padding",
              "coinbasederivatives.ordersapi.padding",
              FT_BYTES,
              BASE_NONE,
              NULL,
              0x0,
              "Tcp sbe alignment padding",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_password,
            { "Password",
              "coinbasederivatives.ordersapi.password",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Logon password",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_product_id,
            { "Product Id",
              "coinbasederivatives.ordersapi.productid",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "productId",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_protocol_id,
            { "Protocol Id",
              "coinbasederivatives.ordersapi.protocolid",
              FT_UINT8,
              BASE_DEC,
              VALS(coinbasederivatives_ordersapi_protocol_id_vals),
              0x0,
              "Coinbase protocol identifier",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_quantity,
            { "Quantity",
              "coinbasederivatives.ordersapi.quantity",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "Quantity with 0 decimal places",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_receive_time,
            { "Receive Time",
              "coinbasederivatives.ordersapi.receivetime",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "receiveTime",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_ref_sequence_number,
            { "Ref Sequence Number",
              "coinbasederivatives.ordersapi.refsequencenumber",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "refSequenceNumber",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_reject_reason,
            { "Reject Reason",
              "coinbasederivatives.ordersapi.rejectreason",
              FT_INT32,
              BASE_DEC,
              VALS(coinbasederivatives_ordersapi_reject_reason_vals),
              0x0,
              "reason",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_request_time,
            { "Request Time",
              "coinbasederivatives.ordersapi.requesttime",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "requestTime",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_request_trading_lock,
            { "Request Trading Lock",
              "coinbasederivatives.ordersapi.requesttradinglock",
              FT_INT8,
              BASE_DEC,
              VALS(coinbasederivatives_ordersapi_request_trading_lock_vals),
              0x0,
              "requestTradingLock",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_resend_reject_reason,
            { "Resend Reject Reason",
              "coinbasederivatives.ordersapi.resendrejectreason",
              FT_INT8,
              BASE_DEC,
              VALS(coinbasederivatives_ordersapi_resend_reject_reason_vals),
              0x0,
              "rejectReason",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_resent_event_count,
            { "Resent Event Count",
              "coinbasederivatives.ordersapi.resenteventcount",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "resentEventCount",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_reserved,
            { "Reserved",
              "coinbasederivatives.ordersapi.reserved",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Reserved for future use",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_reserved_byte,
            { "Reserved Byte",
              "coinbasederivatives.ordersapi.reservedbyte",
              FT_INT8,
              BASE_DEC,
              NULL,
              0x0,
              "reserved",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_reset_seq_num,
            { "Reset Seq Num",
              "coinbasederivatives.ordersapi.resetseqnum",
              FT_INT8,
              BASE_DEC,
              VALS(coinbasederivatives_ordersapi_reset_seq_num_vals),
              0x0,
              "resetSeqNum",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_schema_id,
            { "Schema Id",
              "coinbasederivatives.ordersapi.schemaid",
              FT_UINT16,
              BASE_DEC,
              VALS(coinbasederivatives_ordersapi_schema_id_vals),
              0x0,
              "Identifier of the schema publishing the message",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_security_type,
            { "Security Type",
              "coinbasederivatives.ordersapi.securitytype",
              FT_UINT8,
              BASE_DEC,
              VALS(coinbasederivatives_ordersapi_security_type_vals),
              0x0,
              "securityType",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_send_time_epoch_nanos,
            { "Send Time Epoch Nanos",
              "coinbasederivatives.ordersapi.sendtimeepochnanos",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "UTC timestamp of when the message was sent, nanoseconds since Unix epoch (January 1st, 1970, 00:00:00 GMT)",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_sequence_number,
            { "Sequence Number",
              "coinbasederivatives.ordersapi.sequencenumber",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Outbound sequence number per session",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_server_time,
            { "Server Time",
              "coinbasederivatives.ordersapi.servertime",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "serverTime",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_side,
            { "Side",
              "coinbasederivatives.ordersapi.side",
              FT_INT8,
              BASE_DEC,
              VALS(coinbasederivatives_ordersapi_side_vals),
              0x0,
              "1 buy, -1 sell",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_symbol,
            { "Symbol",
              "coinbasederivatives.ordersapi.symbol",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Instrument symbol",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_template_id,
            { "Template Id",
              "coinbasederivatives.ordersapi.templateid",
              FT_UINT16,
              BASE_DEC,
              VALS(coinbasederivatives_ordersapi_template_id_vals),
              0x0,
              "Template ID used to encode the message",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_time_in_force,
            { "Time In Force",
              "coinbasederivatives.ordersapi.timeinforce",
              FT_INT8,
              BASE_CUSTOM,
              CF_FUNC(coinbasederivatives_ordersapi_format_time_in_force),
              0x0,
              "timeInForce",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_timestamp,
            { "Timestamp",
              "coinbasederivatives.ordersapi.timestamp",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "Nanoseconds since epoch",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_to_sequence_number,
            { "To Sequence Number",
              "coinbasederivatives.ordersapi.tosequencenumber",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "toSequenceNumber",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_total_filled,
            { "Total Filled",
              "coinbasederivatives.ordersapi.totalfilled",
              FT_INT32,
              BASE_DEC,
              NULL,
              0x0,
              "totalFilled",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_trader,
            { "Trader",
              "coinbasederivatives.ordersapi.trader",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Trader, a zero padded ascii string",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_trading_instrument_status,
            { "Trading Instrument Status",
              "coinbasederivatives.ordersapi.tradinginstrumentstatus",
              FT_INT8,
              BASE_DEC,
              VALS(coinbasederivatives_ordersapi_trading_instrument_status_vals),
              0x0,
              "status",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_trading_lock_applied,
            { "Trading Lock Applied",
              "coinbasederivatives.ordersapi.tradinglockapplied",
              FT_INT8,
              BASE_DEC,
              VALS(coinbasederivatives_ordersapi_trading_lock_applied_vals),
              0x0,
              "tradingLockApplied",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_username,
            { "Username",
              "coinbasederivatives.ordersapi.username",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Logon username",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_version,
            { "Version",
              "coinbasederivatives.ordersapi.version",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Schema version",
              HFILL } },

        /* Bit Fields */
        { &hf_coinbasederivatives_ordersapi_is_resend,
            { "Is Resend",
              "coinbasederivatives.ordersapi.isresend",
              FT_BOOLEAN,
              8,
              NULL,
              0x01,
              "Possibly resent message indicator (Bit 0)",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_post_only,
            { "Post Only",
              "coinbasederivatives.ordersapi.postonly",
              FT_BOOLEAN,
              8,
              NULL,
              0x01,
              "postOnly",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_reserved_2_to_8,
            { "Reserved 2 To 8",
              "coinbasederivatives.ordersapi.reserved2to8",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0xFE,
              "7 reserved bits",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_reserved_bits,
            { "Reserved Bits",
              "coinbasederivatives.ordersapi.reservedbits",
              FT_UINT8,
              BASE_DEC,
              NULL,
              0xFE,
              "Bits reserved for future use",
              HFILL } },

        /* Bitfields */
        { &hf_coinbasederivatives_ordersapi_session_flags,
            { "Session Flags",
              "coinbasederivatives.ordersapi.sessionflags",
              FT_UINT8,
              BASE_HEX,
              NULL,
              0x0,
              "Uint8 bit set carrying the isResend indicator",
              HFILL } },
        { &hf_coinbasederivatives_ordersapi_new_order_flags,
            { "New Order Flags",
              "coinbasederivatives.ordersapi.neworderflags",
              FT_UINT8,
              BASE_HEX,
              NULL,
              0x0,
              "NewOrderFlags bit set",
              HFILL } },
    };

    static int *ett[] = {
        &ett_coinbasederivatives_ordersapi,
        &ett_coinbasederivatives_ordersapi_header,
        &ett_coinbasederivatives_ordersapi_message,
        &ett_coinbasederivatives_ordersapi_session_flags,
        &ett_coinbasederivatives_ordersapi_new_order_flags,
        &ett_coinbasederivatives_ordersapi_message_header,
        &ett_coinbasederivatives_ordersapi_data,
    };

    static ei_register_info ei[] = {
        { &ei_coinbasederivatives_ordersapi_length,
            { "coinbasederivatives.ordersapi.length.invalid",
              PI_MALFORMED,
              PI_ERROR,
              "Message length does not account for the parsed fields",
              EXPFILL } },
    };

    proto_coinbasederivatives_ordersapi = proto_register_protocol("CoinbaseDerivatives OrdersApi", "COINBASEDERIVATIVES/ORDERSAPI", "coinbasederivatives.ordersapi");

    proto_register_field_array(proto_coinbasederivatives_ordersapi, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    expert_module_t *expert_coinbasederivatives_ordersapi = expert_register_protocol(proto_coinbasederivatives_ordersapi);
    expert_register_field_array(expert_coinbasederivatives_ordersapi, ei, array_length(ei));

    module_t *preferences = prefs_register_protocol(proto_coinbasederivatives_ordersapi, NULL);

    prefs_register_enum_preference(
        preferences,
        "version",
        "Protocol version",
        "Version used when dissecting, Automatic selects by the packet send time",
        &coinbasederivatives_ordersapi_pref_version,
        coinbasederivatives_ordersapi_pref_version_vals,
        false);

    prefs_register_bool_preference(
        preferences,
        "show.headers",
        "Show Headers",
        "Show Headers in the protocol tree",
        &coinbasederivatives_ordersapi_show_headers);

    prefs_register_bool_preference(
        preferences,
        "show.schemamessages",
        "Show Schema Messages",
        "Show Schema Messages in the protocol tree",
        &coinbasederivatives_ordersapi_show_schema_messages);

    prefs_register_bool_preference(
        preferences,
        "show.applicationmessages",
        "Show Application Messages",
        "Show Application Messages in the protocol tree",
        &coinbasederivatives_ordersapi_show_application_messages);

    prefs_register_bool_preference(
        preferences,
        "show.structs",
        "Show Structs",
        "Show Structs in the protocol tree",
        &coinbasederivatives_ordersapi_show_structs);

    prefs_register_bool_preference(
        preferences,
        "show.padding",
        "Show Padding",
        "Show padding bytes in the protocol tree",
        &coinbasederivatives_ordersapi_show_padding);

    prefs_register_uint_preference(
        preferences,
        "decimal.places",
        "Decimal places",
        "Decimal places shown for scaled fields, the default is the full wire precision",
        10,
        &coinbasederivatives_ordersapi_pref_decimal_places);

    coinbasederivatives_ordersapi_handle = register_dissector("coinbasederivatives.ordersapi", dissect_coinbasederivatives_ordersapi, proto_coinbasederivatives_ordersapi);
}

void
proto_reg_handoff_coinbasederivatives_ordersapi(void)
{
    heur_dissector_add("tcp", dissect_coinbasederivatives_ordersapi_heur, "CoinbaseDerivatives OrdersApi over TCP",
        "coinbasederivatives_ordersapi_tcp", proto_coinbasederivatives_ordersapi, HEURISTIC_ENABLE);

    dissector_add_for_decode_as("tcp.port", coinbasederivatives_ordersapi_handle);
}
