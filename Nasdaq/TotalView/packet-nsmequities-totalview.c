/* packet-nsmequities-totalview.c
 * Nasdaq TotalView Itch Wireshark Dissector
 *
 * Protocol:
 *   Organization: National Association of Securities Dealers Automated Quotations (Nasdaq)
 *   Selection: automatic by send time, or forced by preference
 *   Versions:
 *     Version   Publication
 *     5.2       Sunday, February 1, 2026
 *     5.0.2026  Thursday, June 11, 2026
 *     5.0.2023  Friday, April 28, 2023
 *     5.0.2022  Friday, January 7, 2022
 *     5.0.2018  Saturday, March 3, 2018
 *     5.0.2017  Tuesday, September 12, 2017
 *     4.1       Thursday, June 12, 2014
 *     3.2       Thursday, June 12, 2014
 *     4.0       Wednesday, October 6, 2010
 *     3.1       Wednesday, October 6, 2010
 *     3.1.f     Wednesday, July 8, 2009
 *     4.0.f     Friday, May 29, 2009
 *     3.0       Tuesday, September 16, 2008
 *     2.0.a     Thursday, February 15, 2007
 *     2.0       Wednesday, August 9, 2006
 *     1.0       Wednesday, August 9, 2006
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
#include <epan/dissectors/packet-tcp.h>
#include <wsutil/array.h>
#include <wsutil/str_util.h>

void proto_register_nsmequities_totalview(void);
void proto_reg_handoff_nsmequities_totalview(void);

static dissector_handle_t nsmequities_totalview_handle;

static int proto_nsmequities_totalview;

/*
 * NsmEquities TotalView Header
 */

#define NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_HEADER_SIZE 3 /* Client Soup Bin Tcp Packet */
#define NSMEQUITIES_TOTALVIEW_SERVER_PACKET_HEADER_SIZE 3 /* Server Soup Bin Tcp Packet */
#define NSMEQUITIES_TOTALVIEW_PACKET_HEADER_SIZE 20 /* Packet Header */

/*
 * NsmEquities TotalView Field Handles
 */

static int hf_nsmequities_totalview_accepted_sequence_number;
static int hf_nsmequities_totalview_accepted_sequence_number_v502023;
static int hf_nsmequities_totalview_accepted_sequence_number_v32;
static int hf_nsmequities_totalview_accepted_sequence_number_v30;
static int hf_nsmequities_totalview_accepted_session;
static int hf_nsmequities_totalview_accepted_session_v32;
static int hf_nsmequities_totalview_attribution;
static int hf_nsmequities_totalview_auction_collar_extension;
static int hf_nsmequities_totalview_auction_collar_extension_v502026;
static int hf_nsmequities_totalview_auction_collar_reference_price;
static int hf_nsmequities_totalview_authenticity;
static int hf_nsmequities_totalview_breached_level;
static int hf_nsmequities_totalview_buy_sell_indicator;
static int hf_nsmequities_totalview_canceled_shares;
static int hf_nsmequities_totalview_canceled_shares_v32;
static int hf_nsmequities_totalview_canceled_shares_v10;
static int hf_nsmequities_totalview_cancelled_shares;
static int hf_nsmequities_totalview_client_packet_type;
static int hf_nsmequities_totalview_contra_broker_code;
static int hf_nsmequities_totalview_cross_price;
static int hf_nsmequities_totalview_cross_price_v32;
static int hf_nsmequities_totalview_cross_shares;
static int hf_nsmequities_totalview_cross_shares_v32;
static int hf_nsmequities_totalview_cross_type;
static int hf_nsmequities_totalview_current_reference_price;
static int hf_nsmequities_totalview_current_reference_price_v32;
static int hf_nsmequities_totalview_debug_text;
static int hf_nsmequities_totalview_display;
static int hf_nsmequities_totalview_elo_flag;
static int hf_nsmequities_totalview_etp_flag;
static int hf_nsmequities_totalview_etp_leverage_factor;
static int hf_nsmequities_totalview_event_code;
static int hf_nsmequities_totalview_executed_shares;
static int hf_nsmequities_totalview_executed_shares_v32;
static int hf_nsmequities_totalview_executed_shares_v10;
static int hf_nsmequities_totalview_execution_price;
static int hf_nsmequities_totalview_execution_price_v32;
static int hf_nsmequities_totalview_far_price;
static int hf_nsmequities_totalview_far_price_v32;
static int hf_nsmequities_totalview_financial_status_indicator;
static int hf_nsmequities_totalview_imbalance_direction;
static int hf_nsmequities_totalview_imbalance_shares;
static int hf_nsmequities_totalview_imbalance_shares_v32;
static int hf_nsmequities_totalview_interest_flag;
static int hf_nsmequities_totalview_inverse_indicator;
static int hf_nsmequities_totalview_ipo_flag;
static int hf_nsmequities_totalview_ipo_price;
static int hf_nsmequities_totalview_ipo_quotation_release_qualifier;
static int hf_nsmequities_totalview_ipo_quotation_release_time;
static int hf_nsmequities_totalview_issue_classification;
static int hf_nsmequities_totalview_issue_sub_type;
static int hf_nsmequities_totalview_level_1;
static int hf_nsmequities_totalview_level_2;
static int hf_nsmequities_totalview_level_3;
static int hf_nsmequities_totalview_locate_code;
static int hf_nsmequities_totalview_lower_auction_collar_price;
static int hf_nsmequities_totalview_lower_price_range_collar;
static int hf_nsmequities_totalview_luld_reference_price_tier;
static int hf_nsmequities_totalview_market_category;
static int hf_nsmequities_totalview_market_code;
static int hf_nsmequities_totalview_market_maker_mode;
static int hf_nsmequities_totalview_market_participant_state;
static int hf_nsmequities_totalview_market_session_indicator;
static int hf_nsmequities_totalview_match_number;
static int hf_nsmequities_totalview_match_number_v32;
static int hf_nsmequities_totalview_match_number_v30;
static int hf_nsmequities_totalview_maximum_allowable_price;
static int hf_nsmequities_totalview_message_count;
static int hf_nsmequities_totalview_message_count_v30;
static int hf_nsmequities_totalview_message_length;
static int hf_nsmequities_totalview_message_length_v30;
static int hf_nsmequities_totalview_message_type;
static int hf_nsmequities_totalview_millisecond;
static int hf_nsmequities_totalview_minimum_allowable_price;
static int hf_nsmequities_totalview_mmid;
static int hf_nsmequities_totalview_mpid;
static int hf_nsmequities_totalview_nanoseconds;
static int hf_nsmequities_totalview_near_execution_price;
static int hf_nsmequities_totalview_near_execution_time;
static int hf_nsmequities_totalview_near_execution_time_v502026;
static int hf_nsmequities_totalview_near_price;
static int hf_nsmequities_totalview_near_price_v32;
static int hf_nsmequities_totalview_new_order_reference_number;
static int hf_nsmequities_totalview_new_order_reference_number_v32;
static int hf_nsmequities_totalview_open_eligibility_status;
static int hf_nsmequities_totalview_operational_halt_action;
static int hf_nsmequities_totalview_order_reference_number;
static int hf_nsmequities_totalview_order_reference_number_v32;
static int hf_nsmequities_totalview_order_reference_number_v30;
static int hf_nsmequities_totalview_original_order_reference_number;
static int hf_nsmequities_totalview_original_order_reference_number_v32;
static int hf_nsmequities_totalview_packet_length;
static int hf_nsmequities_totalview_paired_shares;
static int hf_nsmequities_totalview_paired_shares_v32;
static int hf_nsmequities_totalview_password;
static int hf_nsmequities_totalview_password_v32;
static int hf_nsmequities_totalview_price;
static int hf_nsmequities_totalview_price_v32;
static int hf_nsmequities_totalview_price_v10;
static int hf_nsmequities_totalview_price_variation_indicator;
static int hf_nsmequities_totalview_primary_market_maker;
static int hf_nsmequities_totalview_printable;
static int hf_nsmequities_totalview_reason;
static int hf_nsmequities_totalview_reason_code;
static int hf_nsmequities_totalview_reg_sho_action;
static int hf_nsmequities_totalview_reject_reason_code;
static int hf_nsmequities_totalview_requested_sequence_number;
static int hf_nsmequities_totalview_requested_sequence_number_v32;
static int hf_nsmequities_totalview_requested_sequence_number_v30;
static int hf_nsmequities_totalview_requested_session;
static int hf_nsmequities_totalview_requested_session_v32;
static int hf_nsmequities_totalview_reserved;
static int hf_nsmequities_totalview_reserved_1;
static int hf_nsmequities_totalview_round_lot_size;
static int hf_nsmequities_totalview_round_lot_size_v32;
static int hf_nsmequities_totalview_round_lots_only;
static int hf_nsmequities_totalview_second;
static int hf_nsmequities_totalview_second_v32;
static int hf_nsmequities_totalview_sequence_number;
static int hf_nsmequities_totalview_sequence_number_v30;
static int hf_nsmequities_totalview_sequenced_message_type;
static int hf_nsmequities_totalview_server_packet_type;
static int hf_nsmequities_totalview_session;
static int hf_nsmequities_totalview_session_v30;
static int hf_nsmequities_totalview_shares;
static int hf_nsmequities_totalview_shares_v32;
static int hf_nsmequities_totalview_shares_v10;
static int hf_nsmequities_totalview_short_sale_threshold_indicator;
static int hf_nsmequities_totalview_side;
static int hf_nsmequities_totalview_soup_lf;
static int hf_nsmequities_totalview_stock;
static int hf_nsmequities_totalview_stock_v40;
static int hf_nsmequities_totalview_stock_halted;
static int hf_nsmequities_totalview_stock_locate;
static int hf_nsmequities_totalview_text;
static int hf_nsmequities_totalview_timestamp;
static int hf_nsmequities_totalview_timestamp_v20a;
static int hf_nsmequities_totalview_timestamp_v10;
static int hf_nsmequities_totalview_tracking_number;
static int hf_nsmequities_totalview_trading_state;
static int hf_nsmequities_totalview_unsequenced_message;
static int hf_nsmequities_totalview_unsequenced_message_v32;
static int hf_nsmequities_totalview_unsequenced_message_type;
static int hf_nsmequities_totalview_upper_auction_collar_price;
static int hf_nsmequities_totalview_upper_price_range_collar;
static int hf_nsmequities_totalview_username;
static int hf_nsmequities_totalview_username_v32;
static int hf_nsmequities_totalview_time_of_day;
static int hf_nsmequities_totalview_utc;
static int hf_nsmequities_totalview_local;
static int hf_nsmequities_totalview_elapsed_hundredths;
static int hf_nsmequities_totalview_elapsed_milliseconds;
static int hf_nsmequities_totalview_elapsed_nanoseconds;
static int hf_nsmequities_totalview_elapsed_seconds;
static int hf_nsmequities_totalview_sequenced_data_packet_sequence_number;

/*
 * NsmEquities TotalView Subtrees
 */

static int ett_nsmequities_totalview;
static int ett_nsmequities_totalview_header;
static int ett_nsmequities_totalview_message;
static int ett_nsmequities_totalview_timestamp;
static int ett_nsmequities_totalview_client_packet_header;
static int ett_nsmequities_totalview_server_packet_header;
static int ett_nsmequities_totalview_message_header;
static int ett_nsmequities_totalview_message_header_v502026;
static int ett_nsmequities_totalview_client_packet_header_v32;
static int ett_nsmequities_totalview_server_packet_header_v32;
static int ett_nsmequities_totalview_sequenced_message_header;
static int ett_nsmequities_totalview_message_header_v30;
static int ett_nsmequities_totalview_sequenced_message_header_v20a;
static int ett_nsmequities_totalview_message_header_v20a;
static int ett_nsmequities_totalview_sequenced_message_header_v10;

/*
 * NsmEquities TotalView Expert Information
 */

static expert_field ei_nsmequities_totalview_length;

/*
 * NsmEquities TotalView Preferences
 */


#define NSMEQUITIES_TOTALVIEW_VERSION_AUTOMATIC 0
#define NSMEQUITIES_TOTALVIEW_VERSION_5_2     1
#define NSMEQUITIES_TOTALVIEW_VERSION_5_0_2026     2
#define NSMEQUITIES_TOTALVIEW_VERSION_5_0_2023     3
#define NSMEQUITIES_TOTALVIEW_VERSION_5_0_2022     4
#define NSMEQUITIES_TOTALVIEW_VERSION_5_0_2018     5
#define NSMEQUITIES_TOTALVIEW_VERSION_5_0_2017     6
#define NSMEQUITIES_TOTALVIEW_VERSION_4_1     7
#define NSMEQUITIES_TOTALVIEW_VERSION_3_2     8
#define NSMEQUITIES_TOTALVIEW_VERSION_4_0     9
#define NSMEQUITIES_TOTALVIEW_VERSION_3_1     10
#define NSMEQUITIES_TOTALVIEW_VERSION_3_1_f     11
#define NSMEQUITIES_TOTALVIEW_VERSION_4_0_f     12
#define NSMEQUITIES_TOTALVIEW_VERSION_3_0     13
#define NSMEQUITIES_TOTALVIEW_VERSION_2_0_a     14
#define NSMEQUITIES_TOTALVIEW_VERSION_2_0     15
#define NSMEQUITIES_TOTALVIEW_VERSION_1_0     16

static const enum_val_t nsmequities_totalview_pref_version_vals[] = {
    { "automatic", "Automatic (by send time)", NSMEQUITIES_TOTALVIEW_VERSION_AUTOMATIC },
    { "v5.2", "5.2", NSMEQUITIES_TOTALVIEW_VERSION_5_2 },
    { "v5.0.2026", "5.0.2026", NSMEQUITIES_TOTALVIEW_VERSION_5_0_2026 },
    { "v5.0.2023", "5.0.2023", NSMEQUITIES_TOTALVIEW_VERSION_5_0_2023 },
    { "v5.0.2022", "5.0.2022", NSMEQUITIES_TOTALVIEW_VERSION_5_0_2022 },
    { "v5.0.2018", "5.0.2018", NSMEQUITIES_TOTALVIEW_VERSION_5_0_2018 },
    { "v5.0.2017", "5.0.2017", NSMEQUITIES_TOTALVIEW_VERSION_5_0_2017 },
    { "v4.1", "4.1", NSMEQUITIES_TOTALVIEW_VERSION_4_1 },
    { "v3.2", "3.2", NSMEQUITIES_TOTALVIEW_VERSION_3_2 },
    { "v4.0", "4.0", NSMEQUITIES_TOTALVIEW_VERSION_4_0 },
    { "v3.1", "3.1", NSMEQUITIES_TOTALVIEW_VERSION_3_1 },
    { "v3.1.f", "3.1.f", NSMEQUITIES_TOTALVIEW_VERSION_3_1_f },
    { "v4.0.f", "4.0.f", NSMEQUITIES_TOTALVIEW_VERSION_4_0_f },
    { "v3.0", "3.0", NSMEQUITIES_TOTALVIEW_VERSION_3_0 },
    { "v2.0.a", "2.0.a", NSMEQUITIES_TOTALVIEW_VERSION_2_0_a },
    { "v2.0", "2.0", NSMEQUITIES_TOTALVIEW_VERSION_2_0 },
    { "v1.0", "1.0", NSMEQUITIES_TOTALVIEW_VERSION_1_0 },
    { NULL, NULL, 0 }
};

/* The version a frame was read with, for the protocol line */
static const char *
nsmequities_totalview_version_name(int version)
{
    switch (version) {
    case NSMEQUITIES_TOTALVIEW_VERSION_5_2:
        return "5.2";
    case NSMEQUITIES_TOTALVIEW_VERSION_5_0_2026:
        return "5.0.2026";
    case NSMEQUITIES_TOTALVIEW_VERSION_5_0_2023:
        return "5.0.2023";
    case NSMEQUITIES_TOTALVIEW_VERSION_5_0_2022:
        return "5.0.2022";
    case NSMEQUITIES_TOTALVIEW_VERSION_5_0_2018:
        return "5.0.2018";
    case NSMEQUITIES_TOTALVIEW_VERSION_5_0_2017:
        return "5.0.2017";
    case NSMEQUITIES_TOTALVIEW_VERSION_4_1:
        return "4.1";
    case NSMEQUITIES_TOTALVIEW_VERSION_3_2:
        return "3.2";
    case NSMEQUITIES_TOTALVIEW_VERSION_4_0:
        return "4.0";
    case NSMEQUITIES_TOTALVIEW_VERSION_3_1:
        return "3.1";
    case NSMEQUITIES_TOTALVIEW_VERSION_3_1_f:
        return "3.1.f";
    case NSMEQUITIES_TOTALVIEW_VERSION_4_0_f:
        return "4.0.f";
    case NSMEQUITIES_TOTALVIEW_VERSION_3_0:
        return "3.0";
    case NSMEQUITIES_TOTALVIEW_VERSION_2_0_a:
        return "2.0.a";
    case NSMEQUITIES_TOTALVIEW_VERSION_2_0:
        return "2.0";
    case NSMEQUITIES_TOTALVIEW_VERSION_1_0:
        return "1.0";
    }

    return "";
}

static int nsmequities_totalview_pref_version = NSMEQUITIES_TOTALVIEW_VERSION_AUTOMATIC;

/* Version effective times, seconds since the unix epoch */
#define NSMEQUITIES_TOTALVIEW_EFFECTIVE_5_2 UINT64_C(1796515200) /* 2026-12-06 */
#define NSMEQUITIES_TOTALVIEW_EFFECTIVE_5_0_2026 UINT64_C(1752451200) /* 2025-07-14 */
#define NSMEQUITIES_TOTALVIEW_EFFECTIVE_5_0_2023 UINT64_C(1682640000) /* 2023-04-28 */
#define NSMEQUITIES_TOTALVIEW_EFFECTIVE_5_0_2022 UINT64_C(1646611200) /* 2022-03-07 */
#define NSMEQUITIES_TOTALVIEW_EFFECTIVE_5_0_2018 UINT64_C(1528070400) /* 2018-06-04 */
#define NSMEQUITIES_TOTALVIEW_EFFECTIVE_5_0_2017 UINT64_C(1511136000) /* 2017-11-20 */
#define NSMEQUITIES_TOTALVIEW_EFFECTIVE_4_1 UINT64_C(1402531200) /* 2014-06-12 */
#define NSMEQUITIES_TOTALVIEW_EFFECTIVE_3_2 UINT64_C(1402531200) /* 2014-06-12 */
#define NSMEQUITIES_TOTALVIEW_EFFECTIVE_4_0 UINT64_C(1225497600) /* 2008-11-01 */
#define NSMEQUITIES_TOTALVIEW_EFFECTIVE_3_1 UINT64_C(1286323200) /* 2010-10-06 */
#define NSMEQUITIES_TOTALVIEW_EFFECTIVE_3_1_f UINT64_C(1247011200) /* 2009-07-08 */
#define NSMEQUITIES_TOTALVIEW_EFFECTIVE_4_0_f UINT64_C(1243555200) /* 2009-05-29 */
#define NSMEQUITIES_TOTALVIEW_EFFECTIVE_3_0 UINT64_C(1222646400) /* 2008-09-29 */
#define NSMEQUITIES_TOTALVIEW_EFFECTIVE_2_0_a UINT64_C(1171497600) /* 2007-02-15 */
#define NSMEQUITIES_TOTALVIEW_EFFECTIVE_2_0 UINT64_C(1041552000) /* 2003-01-03 */

/* Show preferences, one per message and struct */
static bool nsmequities_totalview_show_headers = true;
static bool nsmequities_totalview_show_session_messages = true;
static bool nsmequities_totalview_show_application_messages = true;
static bool nsmequities_totalview_show_messages = true;

/* Show padding preference */

static bool nsmequities_totalview_show_padding = false;

/* Decimal places shown, the wire precision by default */

static unsigned nsmequities_totalview_pref_decimal_places = 8;

/* Ipo Quotation Release Time read as a time of day, which is the default */

static bool nsmequities_totalview_pref_read_ipoquotationreleasetime = true;

/* Millisecond read as a time of day, which is the default */

static bool nsmequities_totalview_pref_read_millisecond = true;

/* Nanoseconds read as a time of day, which is the default */

static bool nsmequities_totalview_pref_read_nanoseconds = true;

/* Near Execution Time read as a time of day, which is the default */

static bool nsmequities_totalview_pref_read_nearexecutiontime = true;

/* Second read as a time of day, which is the default */

static bool nsmequities_totalview_pref_read_second = true;

/* Timestamp read as a time of day, which is the default */

static bool nsmequities_totalview_pref_read_timestamp = true;

/* Connection roles, Client is the initiator, Server is the acceptor */
#define NSMEQUITIES_TOTALVIEW_ROLE_RESOLVE 0
#define NSMEQUITIES_TOTALVIEW_ROLE_INITIATOR 1
#define NSMEQUITIES_TOTALVIEW_ROLE_ACCEPTOR 2


static int nsmequities_totalview_pref_assume_role = NSMEQUITIES_TOTALVIEW_ROLE_RESOLVE;
static unsigned nsmequities_totalview_pref_acceptor_port = 0;
static bool nsmequities_totalview_pref_swap_sides = false;

static const enum_val_t nsmequities_totalview_assume_role_vals[] = {
    { "resolve", "Resolve from the conversation", NSMEQUITIES_TOTALVIEW_ROLE_RESOLVE },
    { "initiator", "Initiator (Client)", NSMEQUITIES_TOTALVIEW_ROLE_INITIATOR },
    { "acceptor", "Acceptor (Server)", NSMEQUITIES_TOTALVIEW_ROLE_ACCEPTOR },
    { NULL, NULL, 0 }
};

/* Entries of a repeating group are numbered */

static bool nsmequities_totalview_pref_show_indexes = true;

/*
 * NsmEquities TotalView Methods
 */

/* Select the protocol version, from the preference or the capture
   clock in seconds since the unix epoch, among the versions that
   can have written the schema the frame declares */
static int
nsmequities_totalview_version(uint64_t seconds)
{
    if (nsmequities_totalview_pref_version != NSMEQUITIES_TOTALVIEW_VERSION_AUTOMATIC) {
        return nsmequities_totalview_pref_version;
    }

    if (seconds >= NSMEQUITIES_TOTALVIEW_EFFECTIVE_5_2) {
        return NSMEQUITIES_TOTALVIEW_VERSION_5_2;
    }

    if (seconds >= NSMEQUITIES_TOTALVIEW_EFFECTIVE_5_0_2026) {
        return NSMEQUITIES_TOTALVIEW_VERSION_5_0_2026;
    }

    if (seconds >= NSMEQUITIES_TOTALVIEW_EFFECTIVE_5_0_2023) {
        return NSMEQUITIES_TOTALVIEW_VERSION_5_0_2023;
    }

    if (seconds >= NSMEQUITIES_TOTALVIEW_EFFECTIVE_5_0_2022) {
        return NSMEQUITIES_TOTALVIEW_VERSION_5_0_2022;
    }

    if (seconds >= NSMEQUITIES_TOTALVIEW_EFFECTIVE_5_0_2018) {
        return NSMEQUITIES_TOTALVIEW_VERSION_5_0_2018;
    }

    if (seconds >= NSMEQUITIES_TOTALVIEW_EFFECTIVE_5_0_2017) {
        return NSMEQUITIES_TOTALVIEW_VERSION_5_0_2017;
    }

    if (seconds >= NSMEQUITIES_TOTALVIEW_EFFECTIVE_4_1) {
        return NSMEQUITIES_TOTALVIEW_VERSION_4_1;
    }

    if (seconds >= NSMEQUITIES_TOTALVIEW_EFFECTIVE_3_2) {
        return NSMEQUITIES_TOTALVIEW_VERSION_3_2;
    }

    if (seconds >= NSMEQUITIES_TOTALVIEW_EFFECTIVE_4_0) {
        return NSMEQUITIES_TOTALVIEW_VERSION_4_0;
    }

    if (seconds >= NSMEQUITIES_TOTALVIEW_EFFECTIVE_3_1) {
        return NSMEQUITIES_TOTALVIEW_VERSION_3_1;
    }

    if (seconds >= NSMEQUITIES_TOTALVIEW_EFFECTIVE_3_1_f) {
        return NSMEQUITIES_TOTALVIEW_VERSION_3_1_f;
    }

    if (seconds >= NSMEQUITIES_TOTALVIEW_EFFECTIVE_4_0_f) {
        return NSMEQUITIES_TOTALVIEW_VERSION_4_0_f;
    }

    if (seconds >= NSMEQUITIES_TOTALVIEW_EFFECTIVE_3_0) {
        return NSMEQUITIES_TOTALVIEW_VERSION_3_0;
    }

    if (seconds >= NSMEQUITIES_TOTALVIEW_EFFECTIVE_2_0_a) {
        return NSMEQUITIES_TOTALVIEW_VERSION_2_0_a;
    }

    if (seconds >= NSMEQUITIES_TOTALVIEW_EFFECTIVE_2_0) {
        return NSMEQUITIES_TOTALVIEW_VERSION_2_0;
    }

    return NSMEQUITIES_TOTALVIEW_VERSION_1_0;
}

/* Label an offset from midnight as the clock reads it */
static void
nsmequities_totalview_time_of_day_label(char *buf, size_t size, const nstime_t *time)
{
    uint32_t seconds = (uint32_t)time->secs;

    snprintf(buf, size, "%02u:%02u:%02u.%09u",
        seconds / 3600, (seconds / 60) % 60, seconds % 60, (uint32_t)time->nsecs);
}

/* What this protocol remembers across the frames of a conversation */
typedef struct nsmequities_totalview_conversation {
    address initiator;
    uint32_t port;
    bool swapped;
    uint64_t seconds;
    uint64_t sequence;
    bool sequenced;
} nsmequities_totalview_conversation;

/* Record of the frame's conversation, created on its first frame */
static nsmequities_totalview_conversation *
nsmequities_totalview_conversation_of(packet_info *pinfo)
{
    conversation_t *conversation = find_or_create_conversation(pinfo);
    nsmequities_totalview_conversation *state = (nsmequities_totalview_conversation *)conversation_get_proto_data(conversation, proto_nsmequities_totalview);

    if (state == NULL) {
        state = wmem_new0(wmem_file_scope(), nsmequities_totalview_conversation);
        bool first = !nsmequities_totalview_pref_swap_sides;
        const struct tcp_analysis *tcp = get_tcp_conversation_data_idempotent(conversation);

        /* A connect tells the sides, whoever sent the first frame */
        if (tcp != NULL && tcp->server_port != 0 && pinfo->srcport != pinfo->destport) {
            first = pinfo->srcport != tcp->server_port;
        }

        if (first) {
            copy_address_wmem(wmem_file_scope(), &state->initiator, &pinfo->src);
            state->port = pinfo->srcport;
        } else {
            copy_address_wmem(wmem_file_scope(), &state->initiator, &pinfo->dst);
            state->port = pinfo->destport;
        }

        conversation_add_proto_data(conversation, proto_nsmequities_totalview, state);
    }

    return state;
}

/* The second the dissection in progress sits in */
static uint64_t nsmequities_totalview_anchor;

/* Seed the second from the frame's own record, the frames before it
   established it and a later pass must read the same value */
static void
nsmequities_totalview_anchor_begin(packet_info *pinfo)
{
    uint64_t *seconds = (uint64_t *)p_get_proto_data(wmem_file_scope(), pinfo, proto_nsmequities_totalview, 0);

    if (seconds == NULL) {
        seconds = wmem_new0(wmem_file_scope(), uint64_t);
        *seconds = nsmequities_totalview_conversation_of(pinfo)->seconds;
        p_add_proto_data(wmem_file_scope(), pinfo, proto_nsmequities_totalview, 0, seconds);
    }

    nsmequities_totalview_anchor = *seconds;
}

/* The feed established a second, the messages after it count from it */
static void
nsmequities_totalview_anchor_set(packet_info *pinfo, uint64_t seconds)
{
    nsmequities_totalview_anchor = seconds;

    if (!pinfo->fd->visited) {
        nsmequities_totalview_conversation_of(pinfo)->seconds = seconds;
    }
}

/* The frame a revisit is replaying, and which of its numbers comes next */
static uint32_t nsmequities_totalview_sequence_frame;
static unsigned nsmequities_totalview_sequence_occurrence;

/* The anchor states the number of the stream's next sequenced message */
static void
nsmequities_totalview_sequence_set(packet_info *pinfo, uint64_t first)
{
    if (!pinfo->fd->visited) {
        nsmequities_totalview_conversation *state = nsmequities_totalview_conversation_of(pinfo);

        state->sequence = first;
        state->sequenced = true;
    }
}

/* The number of the sequenced message being dissected, false before any anchor:
   taken in order on the first pass, replayed in the same order on a revisit */
static bool
nsmequities_totalview_sequence_next(packet_info *pinfo, uint64_t *value)
{
    wmem_array_t *taken = (wmem_array_t *)p_get_proto_data(wmem_file_scope(), pinfo, proto_nsmequities_totalview, 2);

    if (!pinfo->fd->visited) {
        nsmequities_totalview_conversation *state = nsmequities_totalview_conversation_of(pinfo);

        if (!state->sequenced) {
            return false;
        }

        if (taken == NULL) {
            taken = wmem_array_new(wmem_file_scope(), sizeof(uint64_t));
            p_add_proto_data(wmem_file_scope(), pinfo, proto_nsmequities_totalview, 2, taken);
        }

        *value = state->sequence++;
        wmem_array_append_one(taken, *value);
        return true;
    }

    if (taken == NULL || wmem_array_get_count(taken) == 0) {
        return false;
    }

    if (nsmequities_totalview_sequence_frame != pinfo->num || nsmequities_totalview_sequence_occurrence >= wmem_array_get_count(taken)) {
        nsmequities_totalview_sequence_frame = pinfo->num;
        nsmequities_totalview_sequence_occurrence = 0;
    }

    *value = *(uint64_t *)wmem_array_index(taken, nsmequities_totalview_sequence_occurrence++);
    return true;
}

/* Date a count from midnight by the frame that carried it. The day is
   settled once per frame, from the first time of day read out of it: the
   messages a frame carries share the day it arrived, and a later pass over
   the frame must read what the first one settled on */
static void
nsmequities_totalview_utc(packet_info *pinfo, uint64_t seconds, uint32_t nanoseconds, nstime_t *instant)
{
    int64_t *midnight = (int64_t *)p_get_proto_data(wmem_file_scope(), pinfo, proto_nsmequities_totalview, 1);

    if (midnight == NULL) {
        int64_t settled = (int64_t)pinfo->abs_ts.secs - (int64_t)seconds;
        int64_t half = 450;

        if (settled < 0) {
            half = -450;
        }

        midnight = wmem_new0(wmem_file_scope(), int64_t);
        *midnight = (settled + half) / 900 * 900;
        p_add_proto_data(wmem_file_scope(), pinfo, proto_nsmequities_totalview, 1, midnight);
    }

    instant->secs = (time_t)(*midnight + (int64_t)seconds);
    instant->nsecs = (int)nanoseconds;
}

/* Round the fraction to the preferred decimal places, half away from zero */
static void
nsmequities_totalview_decimal_places(char *buf)
{
    char *point = strchr(buf, '.');

    if (point == NULL) {
        return;
    }

    unsigned places = nsmequities_totalview_pref_decimal_places;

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
nsmequities_totalview_format_decimal_4_32_unsigned(char *buf, uint32_t raw)
{
    uint64_t value = (uint32_t)raw;
    uint64_t units = value / 10000;
    uint64_t fraction = value % 10000;

    snprintf(buf, ITEM_LABEL_LENGTH, "%" PRIu64 ".%04" PRIu64, units, fraction);

    nsmequities_totalview_decimal_places(buf);
}

/* Format an implied 8 decimal place value */
static void
nsmequities_totalview_format_decimal_8_64_unsigned(char *buf, uint64_t raw)
{
    uint64_t value = (uint64_t)raw;
    uint64_t units = value / 100000000;
    uint64_t fraction = value % 100000000;

    snprintf(buf, ITEM_LABEL_LENGTH, "%" PRIu64 ".%08" PRIu64, units, fraction);

    nsmequities_totalview_decimal_places(buf);
}

/* the number a decimal writing its own point spells */
static const char *
nsmequities_totalview_decimal_text(wmem_allocator_t *pool, const char *text)
{
    const char *at = text + strspn(text, " ");
    const char *sign = "";
    size_t zeros;

    if (*at == '\0') {
        return NULL;
    }

    if (*at == '-') {
        sign = "-";
        at++;
    } else if (*at == '+') {
        sign = "+";
        at++;
    }

    /* a run of zeros spells zero, so the last digit stays */
    zeros = strspn(at, "0");

    if (zeros > 0 && at[zeros] == '\0') {
        zeros--;
    }

    at += zeros;

    if (*at == '.') {
        return wmem_strdup_printf(pool, "%s0%s", sign, at);
    }

    return wmem_strdup_printf(pool, "%s%s", sign, at);
}

/* Is every byte a space: blank digits, which spell no number */
static bool
nsmequities_totalview_is_spaces(tvbuff_t *tvb, unsigned offset, unsigned size)
{
    for (unsigned index = 0; index < size; index++) {
        if (tvb_get_uint8(tvb, offset + index) != 0x20) {
            return false;
        }
    }

    return true;
}

/* Broadcast endpoints from the connectivity model */
typedef struct nsmequities_totalview_endpoint {
    uint8_t address[4];
    uint16_t port;
    const char *name;
} nsmequities_totalview_endpoint;

static const nsmequities_totalview_endpoint nsmequities_totalview_endpoints[] = {
    { { 233, 187, 20, 0 }, 18070, "Feed A Chicago Metro Area" },
    { { 233, 187, 20, 64 }, 18070, "Feed B Chicago Metro Area" },
    { { 233, 54, 12, 111 }, 26477, "Feed A New York Metro Area" },
    { { 233, 49, 196, 111 }, 26477, "Feed B New York Metro Area" },
    { { 233, 86, 230, 143 }, 26477, "New Jersey Metro Area" },
    { { 233, 86, 230, 144 }, 26400, "New Jersey Metro Area" },
    { { 233, 54, 12, 101 }, 26400, "New York Metro Area" },
    { { 233, 54, 12, 219 }, 26477, "Mid-Atlantic Region" },
    { { 233, 54, 12, 119 }, 26477, "New York Metro Area" },
    { { 233, 54, 12, 100 }, 26477, "New York Metro Area" },
    { { 233, 54, 12, 150 }, 26477, "Mid-Atlantic Region" },
    { { 233, 54, 12, 50 }, 26477, "New York Metro Area" },
    { { 233, 54, 12, 102 }, 26477, "New York Metro Area" },
    { { 233, 54, 12, 104 }, 26477, "Secaucus Metro Area" },
    { { 233, 86, 230, 110 }, 26477, "Mid-Atlantic Region" },
    { { 233, 86, 230, 111 }, 26477, "Mid-Atlantic Region" },
    { { 233, 54, 12, 104 }, 26400, "New Jersey Metro Area" },
    { { 233, 74, 125, 137 }, 26400, "New Jersey Metro Area" },
    { { 233, 127, 56, 0 }, 18070, "Feed A London Metro Area" },
    { { 233, 127, 56, 64 }, 18070, "Feed B London Metro Area" },
};

/* The published endpoint a frame was sent to, NULL for any other destination */
static const nsmequities_totalview_endpoint *
nsmequities_totalview_endpoint_of(packet_info *pinfo)
{
    if (pinfo->net_dst.type != AT_IPv4 || pinfo->net_dst.len != 4) {
        return NULL;
    }

    for (size_t index = 0; index < array_length(nsmequities_totalview_endpoints); index++) {
        const nsmequities_totalview_endpoint *endpoint = &nsmequities_totalview_endpoints[index];

        if (pinfo->destport == endpoint->port && memcmp(pinfo->net_dst.data, endpoint->address, 4) == 0) {
            return endpoint;
        }
    }

    return NULL;
}

/*
 * NsmEquities TotalView Fields
 */

/* Accepted Sequence Number */
#define NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_SIZE 20

static unsigned
parse_nsmequities_totalview_accepted_sequence_number(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_SIZE)) {
        proto_tree_add_uint64_format_value(tree, hf_nsmequities_totalview_accepted_sequence_number, tvb, offset, NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_SIZE, 0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_SIZE, ENC_ASCII);

    uint64_t value = (uint64_t)strtoull(text, NULL, 10);

    /* The stream's sequenced messages after it count on from this number */
    nsmequities_totalview_sequence_set(pinfo, value);

    proto_tree_add_uint64(tree, hf_nsmequities_totalview_accepted_sequence_number, tvb, offset, NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_SIZE, value);

    return offset + NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_SIZE;
}

/* Accepted Sequence Number V502023 */
#define NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_V502023_SIZE 20

static unsigned
parse_nsmequities_totalview_accepted_sequence_number_v502023(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_V502023_SIZE)) {
        proto_tree_add_uint64_format_value(tree, hf_nsmequities_totalview_accepted_sequence_number_v502023, tvb, offset, NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_V502023_SIZE, 0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_V502023_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_V502023_SIZE, ENC_ASCII);

    uint64_t value = (uint64_t)strtoull(text, NULL, 10);

    /* The stream's sequenced messages after it count on from this number */
    nsmequities_totalview_sequence_set(pinfo, value);

    proto_tree_add_uint64(tree, hf_nsmequities_totalview_accepted_sequence_number_v502023, tvb, offset, NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_V502023_SIZE, value);

    return offset + NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_V502023_SIZE;
}

/* Accepted Sequence Number V32 */
#define NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_V32_SIZE 20

static unsigned
parse_nsmequities_totalview_accepted_sequence_number_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_V32_SIZE)) {
        proto_tree_add_uint64_format_value(tree, hf_nsmequities_totalview_accepted_sequence_number_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_V32_SIZE, 0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_V32_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_V32_SIZE, ENC_ASCII);

    uint64_t value = (uint64_t)strtoull(text, NULL, 10);

    proto_tree_add_uint64(tree, hf_nsmequities_totalview_accepted_sequence_number_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_V32_SIZE, value);

    return offset + NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_V32_SIZE;
}

/* Accepted Sequence Number V30 */
#define NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_V30_SIZE 10

static unsigned
parse_nsmequities_totalview_accepted_sequence_number_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_V30_SIZE)) {
        proto_tree_add_uint64_format_value(tree, hf_nsmequities_totalview_accepted_sequence_number_v30, tvb, offset, NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_V30_SIZE, 0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_V30_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_V30_SIZE, ENC_ASCII);

    uint64_t value = (uint64_t)strtoull(text, NULL, 10);

    proto_tree_add_uint64(tree, hf_nsmequities_totalview_accepted_sequence_number_v30, tvb, offset, NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_V30_SIZE, value);

    return offset + NSMEQUITIES_TOTALVIEW_ACCEPTED_SEQUENCE_NUMBER_V30_SIZE;
}

/* Accepted Session */
#define NSMEQUITIES_TOTALVIEW_ACCEPTED_SESSION_SIZE 10

static unsigned
parse_nsmequities_totalview_accepted_session(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    char *text = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_ACCEPTED_SESSION_SIZE, ENC_ASCII);

    /* The spaces filling the field out are no part of the value */
    text = g_strchug(text);

    proto_tree_add_string(tree, hf_nsmequities_totalview_accepted_session, tvb, offset, NSMEQUITIES_TOTALVIEW_ACCEPTED_SESSION_SIZE, text);

    return offset + NSMEQUITIES_TOTALVIEW_ACCEPTED_SESSION_SIZE;
}

/* Accepted Session V32 */
#define NSMEQUITIES_TOTALVIEW_ACCEPTED_SESSION_V32_SIZE 10

static unsigned
parse_nsmequities_totalview_accepted_session_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    char *text = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_ACCEPTED_SESSION_V32_SIZE, ENC_ASCII);

    /* The spaces filling the field out are no part of the value */
    text = g_strchug(text);

    proto_tree_add_string(tree, hf_nsmequities_totalview_accepted_session_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_ACCEPTED_SESSION_V32_SIZE, text);

    return offset + NSMEQUITIES_TOTALVIEW_ACCEPTED_SESSION_V32_SIZE;
}

/* Attribution */
#define NSMEQUITIES_TOTALVIEW_ATTRIBUTION_SIZE 4

static unsigned
parse_nsmequities_totalview_attribution(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    char *text = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_ATTRIBUTION_SIZE, ENC_ASCII);

    /* The spaces filling the field out are no part of the value */
    text = g_strchomp(text);

    proto_tree_add_string(tree, hf_nsmequities_totalview_attribution, tvb, offset, NSMEQUITIES_TOTALVIEW_ATTRIBUTION_SIZE, text);

    return offset + NSMEQUITIES_TOTALVIEW_ATTRIBUTION_SIZE;
}

/* Auction Collar Extension */
#define NSMEQUITIES_TOTALVIEW_AUCTION_COLLAR_EXTENSION_SIZE 2

static unsigned
parse_nsmequities_totalview_auction_collar_extension(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_auction_collar_extension, tvb, offset, NSMEQUITIES_TOTALVIEW_AUCTION_COLLAR_EXTENSION_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_AUCTION_COLLAR_EXTENSION_SIZE;
}

/* Auction Collar Extension V502026 */
#define NSMEQUITIES_TOTALVIEW_AUCTION_COLLAR_EXTENSION_V502026_SIZE 4

static unsigned
parse_nsmequities_totalview_auction_collar_extension_v502026(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_auction_collar_extension_v502026, tvb, offset, NSMEQUITIES_TOTALVIEW_AUCTION_COLLAR_EXTENSION_V502026_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_AUCTION_COLLAR_EXTENSION_V502026_SIZE;
}

/* Auction Collar Reference Price */
#define NSMEQUITIES_TOTALVIEW_AUCTION_COLLAR_REFERENCE_PRICE_SIZE 4

static unsigned
parse_nsmequities_totalview_auction_collar_reference_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_auction_collar_reference_price, tvb, offset, NSMEQUITIES_TOTALVIEW_AUCTION_COLLAR_REFERENCE_PRICE_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_AUCTION_COLLAR_REFERENCE_PRICE_SIZE;
}

/* Authenticity */
#define NSMEQUITIES_TOTALVIEW_AUTHENTICITY_SIZE 1

static const value_string nsmequities_totalview_authenticity_vals[] = {
    { 'P', "Live Production" },
    { 'T', "Test" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_authenticity(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_authenticity, tvb, offset, NSMEQUITIES_TOTALVIEW_AUTHENTICITY_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_AUTHENTICITY_SIZE;
}

/* Breached Level */
#define NSMEQUITIES_TOTALVIEW_BREACHED_LEVEL_SIZE 1

static const value_string nsmequities_totalview_breached_level_vals[] = {
    { '1', "Level 1" },
    { '2', "Level 2" },
    { '3', "Level 3" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_breached_level(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_breached_level, tvb, offset, NSMEQUITIES_TOTALVIEW_BREACHED_LEVEL_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_BREACHED_LEVEL_SIZE;
}

/* Buy Sell Indicator */
#define NSMEQUITIES_TOTALVIEW_BUY_SELL_INDICATOR_SIZE 1

static const value_string nsmequities_totalview_buy_sell_indicator_vals[] = {
    { 'B', "Buy" },
    { 'S', "Sell" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_buy_sell_indicator(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_buy_sell_indicator, tvb, offset, NSMEQUITIES_TOTALVIEW_BUY_SELL_INDICATOR_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_BUY_SELL_INDICATOR_SIZE;
}

/* Canceled Shares */
#define NSMEQUITIES_TOTALVIEW_CANCELED_SHARES_SIZE 4

static unsigned
parse_nsmequities_totalview_canceled_shares(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_canceled_shares, tvb, offset, NSMEQUITIES_TOTALVIEW_CANCELED_SHARES_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_CANCELED_SHARES_SIZE;
}

/* Canceled Shares V32 */
#define NSMEQUITIES_TOTALVIEW_CANCELED_SHARES_V32_SIZE 6

static unsigned
parse_nsmequities_totalview_canceled_shares_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_CANCELED_SHARES_V32_SIZE)) {
        proto_tree_add_uint64_format_value(tree, hf_nsmequities_totalview_canceled_shares_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_CANCELED_SHARES_V32_SIZE, 0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_CANCELED_SHARES_V32_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_CANCELED_SHARES_V32_SIZE, ENC_ASCII);

    uint64_t value = (uint64_t)strtoull(text, NULL, 10);

    proto_tree_add_uint64(tree, hf_nsmequities_totalview_canceled_shares_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_CANCELED_SHARES_V32_SIZE, value);

    return offset + NSMEQUITIES_TOTALVIEW_CANCELED_SHARES_V32_SIZE;
}

/* Canceled Shares V10 */
#define NSMEQUITIES_TOTALVIEW_CANCELED_SHARES_V10_SIZE 9

static unsigned
parse_nsmequities_totalview_canceled_shares_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_CANCELED_SHARES_V10_SIZE)) {
        proto_tree_add_uint64_format_value(tree, hf_nsmequities_totalview_canceled_shares_v10, tvb, offset, NSMEQUITIES_TOTALVIEW_CANCELED_SHARES_V10_SIZE, 0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_CANCELED_SHARES_V10_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_CANCELED_SHARES_V10_SIZE, ENC_ASCII);

    uint64_t value = (uint64_t)strtoull(text, NULL, 10);

    proto_tree_add_uint64(tree, hf_nsmequities_totalview_canceled_shares_v10, tvb, offset, NSMEQUITIES_TOTALVIEW_CANCELED_SHARES_V10_SIZE, value);

    return offset + NSMEQUITIES_TOTALVIEW_CANCELED_SHARES_V10_SIZE;
}

/* Cancelled Shares */
#define NSMEQUITIES_TOTALVIEW_CANCELLED_SHARES_SIZE 4

static unsigned
parse_nsmequities_totalview_cancelled_shares(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_cancelled_shares, tvb, offset, NSMEQUITIES_TOTALVIEW_CANCELLED_SHARES_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_CANCELLED_SHARES_SIZE;
}

/* Client Packet Type values the dispatch switches on */
#define NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_DEBUG_PACKET            '+'
#define NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_LOGIN_REQUEST_PACKET    'L'
#define NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_UNSEQUENCED_DATA_PACKET 'U'
#define NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_CLIENT_HEARTBEAT_PACKET 'R'
#define NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_LOGOUT_REQUEST_PACKET   'O'

/* Client Packet Type */
#define NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_SIZE 1

static const value_string nsmequities_totalview_client_packet_type_vals[] = {
    { NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_DEBUG_PACKET, "Debug Packet" },
    { NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_LOGIN_REQUEST_PACKET, "Login Request Packet" },
    { NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_UNSEQUENCED_DATA_PACKET, "Unsequenced Data Packet" },
    { NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_CLIENT_HEARTBEAT_PACKET, "Client Heartbeat Packet" },
    { NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_LOGOUT_REQUEST_PACKET, "Logout Request Packet" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_client_packet_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_client_packet_type, tvb, offset, NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_SIZE;
}

/* Contra Broker Code */
#define NSMEQUITIES_TOTALVIEW_CONTRA_BROKER_CODE_SIZE 4

static unsigned
parse_nsmequities_totalview_contra_broker_code(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when its first byte is a space */
    if (tvb_get_uint8(tvb, offset) == 0x20) {
        proto_tree_add_string_format_value(tree, hf_nsmequities_totalview_contra_broker_code, tvb, offset, NSMEQUITIES_TOTALVIEW_CONTRA_BROKER_CODE_SIZE, "", "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_CONTRA_BROKER_CODE_SIZE;
    }

    char *text = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_CONTRA_BROKER_CODE_SIZE, ENC_ASCII);

    /* The spaces filling the field out are no part of the value */
    text = g_strchomp(text);

    proto_tree_add_string(tree, hf_nsmequities_totalview_contra_broker_code, tvb, offset, NSMEQUITIES_TOTALVIEW_CONTRA_BROKER_CODE_SIZE, text);

    return offset + NSMEQUITIES_TOTALVIEW_CONTRA_BROKER_CODE_SIZE;
}

/* Cross Price */
#define NSMEQUITIES_TOTALVIEW_CROSS_PRICE_SIZE 4

static unsigned
parse_nsmequities_totalview_cross_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_cross_price, tvb, offset, NSMEQUITIES_TOTALVIEW_CROSS_PRICE_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_CROSS_PRICE_SIZE;
}

/* Cross Price V32 */
#define NSMEQUITIES_TOTALVIEW_CROSS_PRICE_V32_SIZE 10

static unsigned
parse_nsmequities_totalview_cross_price_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_CROSS_PRICE_V32_SIZE)) {
        proto_tree_add_double_format_value(tree, hf_nsmequities_totalview_cross_price_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_CROSS_PRICE_V32_SIZE, 0.0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_CROSS_PRICE_V32_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_CROSS_PRICE_V32_SIZE, ENC_ASCII);

    double value = (double)strtoll(text, NULL, 10) / 1e4;

    proto_tree_add_double_format_value(tree, hf_nsmequities_totalview_cross_price_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_CROSS_PRICE_V32_SIZE, value, "%.4f", value);

    return offset + NSMEQUITIES_TOTALVIEW_CROSS_PRICE_V32_SIZE;
}

/* Cross Shares */
#define NSMEQUITIES_TOTALVIEW_CROSS_SHARES_SIZE 8

static unsigned
parse_nsmequities_totalview_cross_shares(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_cross_shares, tvb, offset, NSMEQUITIES_TOTALVIEW_CROSS_SHARES_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_CROSS_SHARES_SIZE;
}

/* Cross Shares V32 */
#define NSMEQUITIES_TOTALVIEW_CROSS_SHARES_V32_SIZE 9

static unsigned
parse_nsmequities_totalview_cross_shares_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_CROSS_SHARES_V32_SIZE)) {
        proto_tree_add_uint64_format_value(tree, hf_nsmequities_totalview_cross_shares_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_CROSS_SHARES_V32_SIZE, 0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_CROSS_SHARES_V32_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_CROSS_SHARES_V32_SIZE, ENC_ASCII);

    uint64_t value = (uint64_t)strtoull(text, NULL, 10);

    proto_tree_add_uint64(tree, hf_nsmequities_totalview_cross_shares_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_CROSS_SHARES_V32_SIZE, value);

    return offset + NSMEQUITIES_TOTALVIEW_CROSS_SHARES_V32_SIZE;
}

/* Cross Type */
#define NSMEQUITIES_TOTALVIEW_CROSS_TYPE_SIZE 1

static const value_string nsmequities_totalview_cross_type_vals[] = {
    { 'O', "Opening" },
    { 'C', "Closing" },
    { 'H', "Halted Or Paused" },
    { 'I', "Intraday Or Post Close" },
    { 'A', "Extended Close" },
    { 'E', "Emc Cross" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_cross_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_cross_type, tvb, offset, NSMEQUITIES_TOTALVIEW_CROSS_TYPE_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_CROSS_TYPE_SIZE;
}

/* Current Reference Price */
#define NSMEQUITIES_TOTALVIEW_CURRENT_REFERENCE_PRICE_SIZE 4

static unsigned
parse_nsmequities_totalview_current_reference_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_current_reference_price, tvb, offset, NSMEQUITIES_TOTALVIEW_CURRENT_REFERENCE_PRICE_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_CURRENT_REFERENCE_PRICE_SIZE;
}

/* Current Reference Price V32 */
#define NSMEQUITIES_TOTALVIEW_CURRENT_REFERENCE_PRICE_V32_SIZE 10

static unsigned
parse_nsmequities_totalview_current_reference_price_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_CURRENT_REFERENCE_PRICE_V32_SIZE)) {
        proto_tree_add_double_format_value(tree, hf_nsmequities_totalview_current_reference_price_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_CURRENT_REFERENCE_PRICE_V32_SIZE, 0.0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_CURRENT_REFERENCE_PRICE_V32_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_CURRENT_REFERENCE_PRICE_V32_SIZE, ENC_ASCII);

    double value = (double)strtoll(text, NULL, 10) / 1e4;

    proto_tree_add_double_format_value(tree, hf_nsmequities_totalview_current_reference_price_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_CURRENT_REFERENCE_PRICE_V32_SIZE, value, "%.4f", value);

    return offset + NSMEQUITIES_TOTALVIEW_CURRENT_REFERENCE_PRICE_V32_SIZE;
}

static unsigned
parse_nsmequities_totalview_debug_text(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset, unsigned size)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_debug_text, tvb, offset, size, ENC_ASCII);

    return offset + size;
}

/* Display */
#define NSMEQUITIES_TOTALVIEW_DISPLAY_SIZE 1

static const value_string nsmequities_totalview_display_vals[] = {
    { 'Y', "Displayable" },
    { 'S', "Flash Order" },
    { 'A', "Attributable" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_display(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_display, tvb, offset, NSMEQUITIES_TOTALVIEW_DISPLAY_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_DISPLAY_SIZE;
}

/* Elo Flag */
#define NSMEQUITIES_TOTALVIEW_ELO_FLAG_SIZE 1

static const value_string nsmequities_totalview_elo_flag_vals[] = {
    { 'Y', "Elo" },
    { 'N', "Non Elo" },
    { ' ', "Not Available" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_elo_flag(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_elo_flag, tvb, offset, NSMEQUITIES_TOTALVIEW_ELO_FLAG_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_ELO_FLAG_SIZE;
}

/* Etp Flag */
#define NSMEQUITIES_TOTALVIEW_ETP_FLAG_SIZE 1

static const value_string nsmequities_totalview_etp_flag_vals[] = {
    { 'Y', "Etp" },
    { 'N', "Not Etp" },
    { ' ', "Not Available" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_etp_flag(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_etp_flag, tvb, offset, NSMEQUITIES_TOTALVIEW_ETP_FLAG_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_ETP_FLAG_SIZE;
}

/* Etp Leverage Factor */
#define NSMEQUITIES_TOTALVIEW_ETP_LEVERAGE_FACTOR_SIZE 4

static unsigned
parse_nsmequities_totalview_etp_leverage_factor(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_etp_leverage_factor, tvb, offset, NSMEQUITIES_TOTALVIEW_ETP_LEVERAGE_FACTOR_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_ETP_LEVERAGE_FACTOR_SIZE;
}

/* Event Code */
#define NSMEQUITIES_TOTALVIEW_EVENT_CODE_SIZE 1

static const value_string nsmequities_totalview_event_code_vals[] = {
    { 'O', "Start Of Messages" },
    { 'S', "Start Of System Hours" },
    { 'Q', "Start Of Market Hours" },
    { 'M', "End Of Market Hours" },
    { 'E', "End Of System Hours" },
    { 'C', "End Of Messages" },
    { 'A', "Emergency Market Condition Halt" },
    { 'R', "Emergency Market Condition Quote Only Period" },
    { 'B', "Emergency Market Condition Resumption" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_event_code(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_event_code, tvb, offset, NSMEQUITIES_TOTALVIEW_EVENT_CODE_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_EVENT_CODE_SIZE;
}

/* Executed Shares */
#define NSMEQUITIES_TOTALVIEW_EXECUTED_SHARES_SIZE 4

static unsigned
parse_nsmequities_totalview_executed_shares(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_executed_shares, tvb, offset, NSMEQUITIES_TOTALVIEW_EXECUTED_SHARES_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_EXECUTED_SHARES_SIZE;
}

/* Executed Shares V32 */
#define NSMEQUITIES_TOTALVIEW_EXECUTED_SHARES_V32_SIZE 6

static unsigned
parse_nsmequities_totalview_executed_shares_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_EXECUTED_SHARES_V32_SIZE)) {
        proto_tree_add_uint64_format_value(tree, hf_nsmequities_totalview_executed_shares_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_EXECUTED_SHARES_V32_SIZE, 0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_EXECUTED_SHARES_V32_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_EXECUTED_SHARES_V32_SIZE, ENC_ASCII);

    uint64_t value = (uint64_t)strtoull(text, NULL, 10);

    proto_tree_add_uint64(tree, hf_nsmequities_totalview_executed_shares_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_EXECUTED_SHARES_V32_SIZE, value);

    return offset + NSMEQUITIES_TOTALVIEW_EXECUTED_SHARES_V32_SIZE;
}

/* Executed Shares V10 */
#define NSMEQUITIES_TOTALVIEW_EXECUTED_SHARES_V10_SIZE 9

static unsigned
parse_nsmequities_totalview_executed_shares_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_EXECUTED_SHARES_V10_SIZE)) {
        proto_tree_add_uint64_format_value(tree, hf_nsmequities_totalview_executed_shares_v10, tvb, offset, NSMEQUITIES_TOTALVIEW_EXECUTED_SHARES_V10_SIZE, 0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_EXECUTED_SHARES_V10_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_EXECUTED_SHARES_V10_SIZE, ENC_ASCII);

    uint64_t value = (uint64_t)strtoull(text, NULL, 10);

    proto_tree_add_uint64(tree, hf_nsmequities_totalview_executed_shares_v10, tvb, offset, NSMEQUITIES_TOTALVIEW_EXECUTED_SHARES_V10_SIZE, value);

    return offset + NSMEQUITIES_TOTALVIEW_EXECUTED_SHARES_V10_SIZE;
}

/* Execution Price */
#define NSMEQUITIES_TOTALVIEW_EXECUTION_PRICE_SIZE 4

static unsigned
parse_nsmequities_totalview_execution_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_execution_price, tvb, offset, NSMEQUITIES_TOTALVIEW_EXECUTION_PRICE_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_EXECUTION_PRICE_SIZE;
}

/* Execution Price V32 */
#define NSMEQUITIES_TOTALVIEW_EXECUTION_PRICE_V32_SIZE 10

static unsigned
parse_nsmequities_totalview_execution_price_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_EXECUTION_PRICE_V32_SIZE)) {
        proto_tree_add_double_format_value(tree, hf_nsmequities_totalview_execution_price_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_EXECUTION_PRICE_V32_SIZE, 0.0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_EXECUTION_PRICE_V32_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_EXECUTION_PRICE_V32_SIZE, ENC_ASCII);

    double value = (double)strtoll(text, NULL, 10) / 1e4;

    proto_tree_add_double_format_value(tree, hf_nsmequities_totalview_execution_price_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_EXECUTION_PRICE_V32_SIZE, value, "%.4f", value);

    return offset + NSMEQUITIES_TOTALVIEW_EXECUTION_PRICE_V32_SIZE;
}

/* Far Price */
#define NSMEQUITIES_TOTALVIEW_FAR_PRICE_SIZE 4

static unsigned
parse_nsmequities_totalview_far_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_far_price, tvb, offset, NSMEQUITIES_TOTALVIEW_FAR_PRICE_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_FAR_PRICE_SIZE;
}

/* Far Price V32 */
#define NSMEQUITIES_TOTALVIEW_FAR_PRICE_V32_SIZE 10

static unsigned
parse_nsmequities_totalview_far_price_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_FAR_PRICE_V32_SIZE)) {
        proto_tree_add_double_format_value(tree, hf_nsmequities_totalview_far_price_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_FAR_PRICE_V32_SIZE, 0.0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_FAR_PRICE_V32_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_FAR_PRICE_V32_SIZE, ENC_ASCII);

    double value = (double)strtoll(text, NULL, 10) / 1e4;

    proto_tree_add_double_format_value(tree, hf_nsmequities_totalview_far_price_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_FAR_PRICE_V32_SIZE, value, "%.4f", value);

    return offset + NSMEQUITIES_TOTALVIEW_FAR_PRICE_V32_SIZE;
}

/* Financial Status Indicator */
#define NSMEQUITIES_TOTALVIEW_FINANCIAL_STATUS_INDICATOR_SIZE 1

static const value_string nsmequities_totalview_financial_status_indicator_vals[] = {
    { 'D', "Deficient" },
    { 'E', "Delinquent" },
    { 'Q', "Bankrupt" },
    { 'S', "Suspended" },
    { 'G', "Deficient And Bankrupt" },
    { 'H', "Deficient And Delinquent" },
    { 'J', "Delinquent And Bankrupt" },
    { 'K', "Deficient Delinquent And Bankrupt" },
    { 'C', "Creations And Redemptions Suspended" },
    { 'N', "Normal" },
    { ' ', "Not Available" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_financial_status_indicator(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_financial_status_indicator, tvb, offset, NSMEQUITIES_TOTALVIEW_FINANCIAL_STATUS_INDICATOR_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_FINANCIAL_STATUS_INDICATOR_SIZE;
}

/* Imbalance Direction */
#define NSMEQUITIES_TOTALVIEW_IMBALANCE_DIRECTION_SIZE 1

static const value_string nsmequities_totalview_imbalance_direction_vals[] = {
    { 'B', "Buy" },
    { 'S', "Sell" },
    { 'N', "None" },
    { 'O', "Insufficient Orders" },
    { 'P', "Paused" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_imbalance_direction(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_imbalance_direction, tvb, offset, NSMEQUITIES_TOTALVIEW_IMBALANCE_DIRECTION_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_IMBALANCE_DIRECTION_SIZE;
}

/* Imbalance Shares */
#define NSMEQUITIES_TOTALVIEW_IMBALANCE_SHARES_SIZE 8

static unsigned
parse_nsmequities_totalview_imbalance_shares(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_imbalance_shares, tvb, offset, NSMEQUITIES_TOTALVIEW_IMBALANCE_SHARES_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_IMBALANCE_SHARES_SIZE;
}

/* Imbalance Shares V32 */
#define NSMEQUITIES_TOTALVIEW_IMBALANCE_SHARES_V32_SIZE 9

static unsigned
parse_nsmequities_totalview_imbalance_shares_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_IMBALANCE_SHARES_V32_SIZE)) {
        proto_tree_add_uint64_format_value(tree, hf_nsmequities_totalview_imbalance_shares_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_IMBALANCE_SHARES_V32_SIZE, 0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_IMBALANCE_SHARES_V32_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_IMBALANCE_SHARES_V32_SIZE, ENC_ASCII);

    uint64_t value = (uint64_t)strtoull(text, NULL, 10);

    proto_tree_add_uint64(tree, hf_nsmequities_totalview_imbalance_shares_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_IMBALANCE_SHARES_V32_SIZE, value);

    return offset + NSMEQUITIES_TOTALVIEW_IMBALANCE_SHARES_V32_SIZE;
}

/* Interest Flag */
#define NSMEQUITIES_TOTALVIEW_INTEREST_FLAG_SIZE 1

static const value_string nsmequities_totalview_interest_flag_vals[] = {
    { 'B', "Buy Side" },
    { 'S', "Sell Side" },
    { 'A', "Both Sides" },
    { 'N', "No Rpi Orders Available" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_interest_flag(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_interest_flag, tvb, offset, NSMEQUITIES_TOTALVIEW_INTEREST_FLAG_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_INTEREST_FLAG_SIZE;
}

/* Inverse Indicator */
#define NSMEQUITIES_TOTALVIEW_INVERSE_INDICATOR_SIZE 1

static const value_string nsmequities_totalview_inverse_indicator_vals[] = {
    { 'Y', "Inverse Etp" },
    { 'N', "Not Inverse Etp" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_inverse_indicator(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_inverse_indicator, tvb, offset, NSMEQUITIES_TOTALVIEW_INVERSE_INDICATOR_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_INVERSE_INDICATOR_SIZE;
}

/* Ipo Flag */
#define NSMEQUITIES_TOTALVIEW_IPO_FLAG_SIZE 1

static const value_string nsmequities_totalview_ipo_flag_vals[] = {
    { 'Y', "Set Up For Ipo Release" },
    { 'N', "Not Set Up For Ipo Release" },
    { ' ', "Not Available" },
    { 'Z', "Non Ipo New Listed Security" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_ipo_flag(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_ipo_flag, tvb, offset, NSMEQUITIES_TOTALVIEW_IPO_FLAG_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_IPO_FLAG_SIZE;
}

/* Ipo Price */
#define NSMEQUITIES_TOTALVIEW_IPO_PRICE_SIZE 4

static unsigned
parse_nsmequities_totalview_ipo_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_ipo_price, tvb, offset, NSMEQUITIES_TOTALVIEW_IPO_PRICE_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_IPO_PRICE_SIZE;
}

/* Ipo Quotation Release Qualifier */
#define NSMEQUITIES_TOTALVIEW_IPO_QUOTATION_RELEASE_QUALIFIER_SIZE 1

static const value_string nsmequities_totalview_ipo_quotation_release_qualifier_vals[] = {
    { 'A', "Anticipated Quotation Release Time" },
    { 'C', "Ipo Release Canceled Or Postponed" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_ipo_quotation_release_qualifier(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_ipo_quotation_release_qualifier, tvb, offset, NSMEQUITIES_TOTALVIEW_IPO_QUOTATION_RELEASE_QUALIFIER_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_IPO_QUOTATION_RELEASE_QUALIFIER_SIZE;
}

/* Ipo Quotation Release Time */
#define NSMEQUITIES_TOTALVIEW_IPO_QUOTATION_RELEASE_TIME_SIZE 4

static unsigned
parse_nsmequities_totalview_ipo_quotation_release_time(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    uint64_t seconds = tvb_get_ntohl(tvb, offset);

    /* The messages after it count from this second */
    nsmequities_totalview_anchor_set(pinfo, seconds);

    if (!nsmequities_totalview_pref_read_ipoquotationreleasetime) {
        proto_tree_add_uint64(tree, hf_nsmequities_totalview_elapsed_seconds, tvb, offset, NSMEQUITIES_TOTALVIEW_IPO_QUOTATION_RELEASE_TIME_SIZE, seconds);

        return offset + NSMEQUITIES_TOTALVIEW_IPO_QUOTATION_RELEASE_TIME_SIZE;
    }

    nstime_t time = {
        .secs = (time_t)(seconds / 1),
        .nsecs = (int)(seconds % 1) * 1000000000,
    };

    nstime_t instant;

    nsmequities_totalview_utc(pinfo, (uint64_t)time.secs, (uint32_t)time.nsecs, &instant);

    /* The instant reads unambiguously, the time of day it was sent at does not */
    proto_item *reading = proto_tree_add_time(tree, hf_nsmequities_totalview_ipo_quotation_release_time, tvb, offset, NSMEQUITIES_TOTALVIEW_IPO_QUOTATION_RELEASE_TIME_SIZE, &instant);

    proto_tree *readings = proto_item_add_subtree(reading, ett_nsmequities_totalview_timestamp);

    char clock[32];

    nsmequities_totalview_time_of_day_label(clock, sizeof(clock), &time);

    proto_item_set_generated(proto_tree_add_time_format_value(readings, hf_nsmequities_totalview_time_of_day, tvb, offset, NSMEQUITIES_TOTALVIEW_IPO_QUOTATION_RELEASE_TIME_SIZE, &time, "%s", clock));
    proto_item_set_generated(proto_tree_add_time(readings, hf_nsmequities_totalview_local, tvb, offset, NSMEQUITIES_TOTALVIEW_IPO_QUOTATION_RELEASE_TIME_SIZE, &instant));
    proto_tree_add_uint64(readings, hf_nsmequities_totalview_elapsed_seconds, tvb, offset, NSMEQUITIES_TOTALVIEW_IPO_QUOTATION_RELEASE_TIME_SIZE, seconds);

    return offset + NSMEQUITIES_TOTALVIEW_IPO_QUOTATION_RELEASE_TIME_SIZE;
}

/* Issue Classification */
#define NSMEQUITIES_TOTALVIEW_ISSUE_CLASSIFICATION_SIZE 1

static const value_string nsmequities_totalview_issue_classification_vals[] = {
    { 'A', "American Depositary Share" },
    { 'B', "Bond" },
    { 'C', "Common Stock" },
    { 'F', "Depository Receipt" },
    { 'I', "Sec 144 A" },
    { 'L', "Limited Partnership" },
    { 'N', "Notes" },
    { 'O', "Ordinary Share" },
    { 'P', "Preferred Stock" },
    { 'Q', "Other Securities" },
    { 'R', "Right" },
    { 'S', "Shares Of Beneficial Interest" },
    { 'T', "Convertible Debenture" },
    { 'U', "Unit" },
    { 'V', "Units Of Beneficial Interest" },
    { 'W', "Warrant" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_issue_classification(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_issue_classification, tvb, offset, NSMEQUITIES_TOTALVIEW_ISSUE_CLASSIFICATION_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_ISSUE_CLASSIFICATION_SIZE;
}

/* Issue Sub Type */
#define NSMEQUITIES_TOTALVIEW_ISSUE_SUB_TYPE_SIZE 2

static const string_string nsmequities_totalview_issue_sub_type_vals[] = {
    { "A", "Preferred Trust Securities" },
    { "AI", "Alpha Index Et Ns" },
    { "B", "Index Based Derivative" },
    { "C", "Common Shares" },
    { "CB", "Commodity Based Trust Shares" },
    { "CF", "Commodity Futures Trust Shares" },
    { "CL", "Commodity Linked Securities" },
    { "CM", "Commodity Index Trust Shares" },
    { "CO", "Collateralized Mortgage Obligation" },
    { "CT", "Currency Trust Shares" },
    { "CU", "Commodity Currency Linked Securities" },
    { "CW", "Currency Warrants" },
    { "D", "Global Depositary Shares" },
    { "E", "Etf Portfolio Depositary Receipt" },
    { "EG", "Equity Gold Shares" },
    { "EI", "Etn Equity Index Linked Securities" },
    { "EM", "Next Shares Exchange Traded Managed Fund" },
    { "EN", "Exchange Traded Notes" },
    { "EU", "Equity Units" },
    { "F", "Holdrs" },
    { "FI", "Etn Fixed Income Linked Securities" },
    { "FL", "Etn Futures Linked Securities" },
    { "G", "Global Shares" },
    { "I", "Etf Index Fund Shares" },
    { "IR", "Interest Rate" },
    { "IW", "Index Warrant" },
    { "IX", "Index Linked Exchangeable Notes" },
    { "J", "Corporate Backed Trust Security" },
    { "L", "Contingent Litigation Right" },
    { "LL", "Limited Liability Company" },
    { "M", "Equity Based Derivative" },
    { "MF", "Managed Fund Shares" },
    { "ML", "Etn Multi Factor Index Linked Securities" },
    { "MT", "Managed Trust Securities" },
    { "N", "Ny Registry Shares" },
    { "O", "Open Ended Mutual Fund" },
    { "P", "Privately Held Security" },
    { "PP", "Poison Pill" },
    { "PU", "Partnership Units" },
    { "Q", "Closed End Funds" },
    { "R", "Reg S" },
    { "RC", "Commodity Redeemable Commodity Linked Securities" },
    { "RF", "Etn Redeemable Futures Linked Securities" },
    { "RT", "Reit" },
    { "RU", "Commodity Redeemable Currency Linked Securities" },
    { "S", "Seed" },
    { "SC", "Spot Rate Closing" },
    { "SI", "Spot Rate Intraday" },
    { "T", "Tracking Stock" },
    { "TC", "Trust Certificates" },
    { "TU", "Trust Units" },
    { "U", "Portal" },
    { "V", "Contingent Value Right" },
    { "W", "Trust Issued Receipts" },
    { "WC", "World Currency Option" },
    { "X", "Trust" },
    { "Y", "Other" },
    { "Z", "Not Applicable" },
    { NULL, NULL }
};

static unsigned
parse_nsmequities_totalview_issue_sub_type(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    char *value = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_ISSUE_SUB_TYPE_SIZE, ENC_ASCII);

    /* Left justified and filled with spaces */
    value = g_strchomp(value);

    proto_tree_add_string_format_value(tree, hf_nsmequities_totalview_issue_sub_type, tvb, offset, NSMEQUITIES_TOTALVIEW_ISSUE_SUB_TYPE_SIZE, value,
        "%s", str_to_str_wmem(pinfo->pool, value, nsmequities_totalview_issue_sub_type_vals, "Unknown (%s)"));

    return offset + NSMEQUITIES_TOTALVIEW_ISSUE_SUB_TYPE_SIZE;
}

/* Level 1 */
#define NSMEQUITIES_TOTALVIEW_LEVEL_1_SIZE 8

static unsigned
parse_nsmequities_totalview_level_1(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_level_1, tvb, offset, NSMEQUITIES_TOTALVIEW_LEVEL_1_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_LEVEL_1_SIZE;
}

/* Level 2 */
#define NSMEQUITIES_TOTALVIEW_LEVEL_2_SIZE 8

static unsigned
parse_nsmequities_totalview_level_2(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_level_2, tvb, offset, NSMEQUITIES_TOTALVIEW_LEVEL_2_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_LEVEL_2_SIZE;
}

/* Level 3 */
#define NSMEQUITIES_TOTALVIEW_LEVEL_3_SIZE 8

static unsigned
parse_nsmequities_totalview_level_3(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_level_3, tvb, offset, NSMEQUITIES_TOTALVIEW_LEVEL_3_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_LEVEL_3_SIZE;
}

/* Locate Code */
#define NSMEQUITIES_TOTALVIEW_LOCATE_CODE_SIZE 2

static unsigned
parse_nsmequities_totalview_locate_code(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_locate_code, tvb, offset, NSMEQUITIES_TOTALVIEW_LOCATE_CODE_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_LOCATE_CODE_SIZE;
}

/* Lower Auction Collar Price */
#define NSMEQUITIES_TOTALVIEW_LOWER_AUCTION_COLLAR_PRICE_SIZE 4

static unsigned
parse_nsmequities_totalview_lower_auction_collar_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_lower_auction_collar_price, tvb, offset, NSMEQUITIES_TOTALVIEW_LOWER_AUCTION_COLLAR_PRICE_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_LOWER_AUCTION_COLLAR_PRICE_SIZE;
}

/* Lower Price Range Collar */
#define NSMEQUITIES_TOTALVIEW_LOWER_PRICE_RANGE_COLLAR_SIZE 4

static unsigned
parse_nsmequities_totalview_lower_price_range_collar(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_lower_price_range_collar, tvb, offset, NSMEQUITIES_TOTALVIEW_LOWER_PRICE_RANGE_COLLAR_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_LOWER_PRICE_RANGE_COLLAR_SIZE;
}

/* Luld Reference Price Tier */
#define NSMEQUITIES_TOTALVIEW_LULD_REFERENCE_PRICE_TIER_SIZE 1

static const value_string nsmequities_totalview_luld_reference_price_tier_vals[] = {
    { '1', "Tier 1" },
    { '2', "Tier 2" },
    { ' ', "Not Available" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_luld_reference_price_tier(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_luld_reference_price_tier, tvb, offset, NSMEQUITIES_TOTALVIEW_LULD_REFERENCE_PRICE_TIER_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_LULD_REFERENCE_PRICE_TIER_SIZE;
}

/* Market Category */
#define NSMEQUITIES_TOTALVIEW_MARKET_CATEGORY_SIZE 1

static const value_string nsmequities_totalview_market_category_vals[] = {
    { 'Q', "Nasdaq Global Select Market" },
    { 'G', "Nasdaq Global Market" },
    { 'S', "Nasdaq Capital Market" },
    { 'N', "Nyse" },
    { 'A', "Nyse American" },
    { 'P', "Nyse Arca" },
    { 'M', "Nyse Texas" },
    { 'Z', "Bats Z" },
    { 'V', "Investors Exchange" },
    { ' ', "Not Available" },
    { 'F', "Texas Exchange" },
    { 'T', "Cqs" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_market_category(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_market_category, tvb, offset, NSMEQUITIES_TOTALVIEW_MARKET_CATEGORY_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_MARKET_CATEGORY_SIZE;
}

/* Market Code */
#define NSMEQUITIES_TOTALVIEW_MARKET_CODE_SIZE 1

static const value_string nsmequities_totalview_market_code_vals[] = {
    { 'Q', "Nasdaq" },
    { 'B', "Nasdaq Texas" },
    { 'X', "Psx" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_market_code(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_market_code, tvb, offset, NSMEQUITIES_TOTALVIEW_MARKET_CODE_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_MARKET_CODE_SIZE;
}

/* Market Maker Mode */
#define NSMEQUITIES_TOTALVIEW_MARKET_MAKER_MODE_SIZE 1

static const value_string nsmequities_totalview_market_maker_mode_vals[] = {
    { 'N', "Normal" },
    { 'P', "Passive" },
    { 'S', "Syndicate" },
    { 'R', "Pre Syndicate" },
    { 'L', "Penalty" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_market_maker_mode(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_market_maker_mode, tvb, offset, NSMEQUITIES_TOTALVIEW_MARKET_MAKER_MODE_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_MARKET_MAKER_MODE_SIZE;
}

/* Market Participant State */
#define NSMEQUITIES_TOTALVIEW_MARKET_PARTICIPANT_STATE_SIZE 1

static const value_string nsmequities_totalview_market_participant_state_vals[] = {
    { 'A', "Active" },
    { 'E', "Excused" },
    { 'W', "Withdrawn" },
    { 'S', "Suspended" },
    { 'D', "Deleted" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_market_participant_state(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_market_participant_state, tvb, offset, NSMEQUITIES_TOTALVIEW_MARKET_PARTICIPANT_STATE_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_MARKET_PARTICIPANT_STATE_SIZE;
}

/* Market Session Indicator */
#define NSMEQUITIES_TOTALVIEW_MARKET_SESSION_INDICATOR_SIZE 1

static const value_string nsmequities_totalview_market_session_indicator_vals[] = {
    { 1, "Global Trading Hours" },
    { 2, "Primary Session" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_market_session_indicator(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_market_session_indicator, tvb, offset, NSMEQUITIES_TOTALVIEW_MARKET_SESSION_INDICATOR_SIZE, ENC_LITTLE_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_MARKET_SESSION_INDICATOR_SIZE;
}

/* Match Number */
#define NSMEQUITIES_TOTALVIEW_MATCH_NUMBER_SIZE 8

static unsigned
parse_nsmequities_totalview_match_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_match_number, tvb, offset, NSMEQUITIES_TOTALVIEW_MATCH_NUMBER_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_MATCH_NUMBER_SIZE;
}

/* Match Number V32 */
#define NSMEQUITIES_TOTALVIEW_MATCH_NUMBER_V32_SIZE 12

static unsigned
parse_nsmequities_totalview_match_number_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_MATCH_NUMBER_V32_SIZE)) {
        proto_tree_add_uint64_format_value(tree, hf_nsmequities_totalview_match_number_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_MATCH_NUMBER_V32_SIZE, 0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_MATCH_NUMBER_V32_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_MATCH_NUMBER_V32_SIZE, ENC_ASCII);

    uint64_t value = (uint64_t)strtoull(text, NULL, 10);

    proto_tree_add_uint64(tree, hf_nsmequities_totalview_match_number_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_MATCH_NUMBER_V32_SIZE, value);

    return offset + NSMEQUITIES_TOTALVIEW_MATCH_NUMBER_V32_SIZE;
}

/* Match Number V30 */
#define NSMEQUITIES_TOTALVIEW_MATCH_NUMBER_V30_SIZE 9

static unsigned
parse_nsmequities_totalview_match_number_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_MATCH_NUMBER_V30_SIZE)) {
        proto_tree_add_uint64_format_value(tree, hf_nsmequities_totalview_match_number_v30, tvb, offset, NSMEQUITIES_TOTALVIEW_MATCH_NUMBER_V30_SIZE, 0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_MATCH_NUMBER_V30_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_MATCH_NUMBER_V30_SIZE, ENC_ASCII);

    uint64_t value = (uint64_t)strtoull(text, NULL, 10);

    proto_tree_add_uint64(tree, hf_nsmequities_totalview_match_number_v30, tvb, offset, NSMEQUITIES_TOTALVIEW_MATCH_NUMBER_V30_SIZE, value);

    return offset + NSMEQUITIES_TOTALVIEW_MATCH_NUMBER_V30_SIZE;
}

/* Maximum Allowable Price */
#define NSMEQUITIES_TOTALVIEW_MAXIMUM_ALLOWABLE_PRICE_SIZE 4

static unsigned
parse_nsmequities_totalview_maximum_allowable_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_maximum_allowable_price, tvb, offset, NSMEQUITIES_TOTALVIEW_MAXIMUM_ALLOWABLE_PRICE_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_MAXIMUM_ALLOWABLE_PRICE_SIZE;
}

/* Message Count values the dispatch switches on */
#define NSMEQUITIES_TOTALVIEW_MESSAGE_COUNT_HEARTBEAT      0
#define NSMEQUITIES_TOTALVIEW_MESSAGE_COUNT_END_OF_SESSION UINT16_MAX

/* Message Count */
#define NSMEQUITIES_TOTALVIEW_MESSAGE_COUNT_SIZE 2

static unsigned
parse_nsmequities_totalview_message_count(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_message_count, tvb, offset, NSMEQUITIES_TOTALVIEW_MESSAGE_COUNT_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_MESSAGE_COUNT_SIZE;
}

/* Message Count V30 values the dispatch switches on */
#define NSMEQUITIES_TOTALVIEW_MESSAGE_COUNT_V30_HEARTBEAT 0

/* Message Count V30 */
#define NSMEQUITIES_TOTALVIEW_MESSAGE_COUNT_V30_SIZE 2

static unsigned
parse_nsmequities_totalview_message_count_v30(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_message_count_v30, tvb, offset, NSMEQUITIES_TOTALVIEW_MESSAGE_COUNT_V30_SIZE, ENC_LITTLE_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_MESSAGE_COUNT_V30_SIZE;
}

/* Message Length */
#define NSMEQUITIES_TOTALVIEW_MESSAGE_LENGTH_SIZE 2

static unsigned
parse_nsmequities_totalview_message_length(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_message_length, tvb, offset, NSMEQUITIES_TOTALVIEW_MESSAGE_LENGTH_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_MESSAGE_LENGTH_SIZE;
}

/* Message Length V30 values the dispatch switches on */
#define NSMEQUITIES_TOTALVIEW_MESSAGE_LENGTH_V30_END_OF_SESSION 0

/* Message Length V30 */
#define NSMEQUITIES_TOTALVIEW_MESSAGE_LENGTH_V30_SIZE 2

static unsigned
parse_nsmequities_totalview_message_length_v30(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_message_length_v30, tvb, offset, NSMEQUITIES_TOTALVIEW_MESSAGE_LENGTH_V30_SIZE, ENC_LITTLE_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_MESSAGE_LENGTH_V30_SIZE;
}

/* Message Type values the dispatch switches on */
#define NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT                                       'S'
#define NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY                                    'R'
#define NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION                               'H'
#define NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR 'Y'
#define NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION                        'L'
#define NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_DECLINE_LEVEL                                 'V'
#define NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_STATUS_LEVEL                                  'W'
#define NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE                          'K'
#define NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_LULD_AUCTION_COLLAR                                'J'
#define NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_OPERATIONAL_HALT                                   'h'
#define NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION                      'A'
#define NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION                    'F'
#define NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED                                     'E'
#define NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE                          'C'
#define NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL                                       'X'
#define NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE                                       'D'
#define NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE                                      'U'
#define NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE                                    'P'
#define NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE                                        'Q'
#define NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE                                       'B'
#define NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR                      'I'
#define NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR                 'N'
#define NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_DIRECT_LISTING_WITH_CAPITAL_RAISE_PRICE_DISCOVERY  'O'
#define NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_TIMESTAMP                                          'T'
#define NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MILLISECONDS                                       'M'

/* Message Type */
#define NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SIZE 1

static const value_string nsmequities_totalview_message_type_vals[] = {
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR, "Reg Sho Short Sale Price Test Restricted Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_DECLINE_LEVEL, "Mwcb Decline Level Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_STATUS_LEVEL, "Mwcb Status Level Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE, "Ipo Quoting Period Update" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_LULD_AUCTION_COLLAR, "Luld Auction Collar Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_OPERATIONAL_HALT, "Operational Halt Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order No Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE, "Order Replace Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE, "Non Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR, "Retail Price Improvement Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_DIRECT_LISTING_WITH_CAPITAL_RAISE_PRICE_DISCOVERY, "Direct Listing With Capital Raise Price Discovery Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_TIMESTAMP, "Timestamp Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MILLISECONDS, "Milliseconds Message" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_message_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_message_type, tvb, offset, NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SIZE;
}

/* Millisecond */
#define NSMEQUITIES_TOTALVIEW_MILLISECOND_SIZE 3

static unsigned
parse_nsmequities_totalview_millisecond(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_MILLISECOND_SIZE, ENC_ASCII);

    uint64_t counted = (uint64_t)strtoull(text, NULL, 10);

    nstime_t elapsed = {
        .secs = (time_t)(counted / 1000),
        .nsecs = (int)(counted % 1000) * 1000000,
    };

    proto_tree_add_time(tree, hf_nsmequities_totalview_millisecond, tvb, offset, NSMEQUITIES_TOTALVIEW_MILLISECOND_SIZE, &elapsed);

    if (nsmequities_totalview_pref_read_millisecond) {
        /* The second the feed established composes the time of day */
        nstime_t time = {
            .secs = (time_t)(nsmequities_totalview_anchor + counted / 1000),
            .nsecs = (int)(counted % 1000) * 1000000,
        };

        nstime_t instant;

        nsmequities_totalview_utc(pinfo, (uint64_t)time.secs, (uint32_t)time.nsecs, &instant);

        proto_item *reading = proto_tree_add_time(tree, hf_nsmequities_totalview_utc, tvb, offset, NSMEQUITIES_TOTALVIEW_MILLISECOND_SIZE, &instant);

        proto_item_set_generated(reading);

        /* The span since midnight the two together count out */
        uint64_t total = nsmequities_totalview_anchor * 1000 + counted;

        proto_tree *readings = proto_item_add_subtree(reading, ett_nsmequities_totalview_timestamp);

        char clock[32];

        nsmequities_totalview_time_of_day_label(clock, sizeof(clock), &time);

        proto_item_set_generated(proto_tree_add_time_format_value(readings, hf_nsmequities_totalview_time_of_day, tvb, offset, NSMEQUITIES_TOTALVIEW_MILLISECOND_SIZE, &time, "%s", clock));
        proto_item_set_generated(proto_tree_add_time(readings, hf_nsmequities_totalview_local, tvb, offset, NSMEQUITIES_TOTALVIEW_MILLISECOND_SIZE, &instant));
        proto_tree_add_uint64(readings, hf_nsmequities_totalview_elapsed_milliseconds, tvb, offset, NSMEQUITIES_TOTALVIEW_MILLISECOND_SIZE, total);

    }

    return offset + NSMEQUITIES_TOTALVIEW_MILLISECOND_SIZE;
}

/* Minimum Allowable Price */
#define NSMEQUITIES_TOTALVIEW_MINIMUM_ALLOWABLE_PRICE_SIZE 4

static unsigned
parse_nsmequities_totalview_minimum_allowable_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_minimum_allowable_price, tvb, offset, NSMEQUITIES_TOTALVIEW_MINIMUM_ALLOWABLE_PRICE_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_MINIMUM_ALLOWABLE_PRICE_SIZE;
}

/* Mmid */
#define NSMEQUITIES_TOTALVIEW_MMID_SIZE 4

static unsigned
parse_nsmequities_totalview_mmid(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    char *text = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_MMID_SIZE, ENC_ASCII);

    /* The spaces filling the field out are no part of the value */
    text = g_strchomp(text);

    proto_tree_add_string(tree, hf_nsmequities_totalview_mmid, tvb, offset, NSMEQUITIES_TOTALVIEW_MMID_SIZE, text);

    return offset + NSMEQUITIES_TOTALVIEW_MMID_SIZE;
}

/* Mpid */
#define NSMEQUITIES_TOTALVIEW_MPID_SIZE 4

static unsigned
parse_nsmequities_totalview_mpid(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    char *text = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_MPID_SIZE, ENC_ASCII);

    /* The spaces filling the field out are no part of the value */
    text = g_strchomp(text);

    proto_tree_add_string(tree, hf_nsmequities_totalview_mpid, tvb, offset, NSMEQUITIES_TOTALVIEW_MPID_SIZE, text);

    return offset + NSMEQUITIES_TOTALVIEW_MPID_SIZE;
}

/* Nanoseconds */
#define NSMEQUITIES_TOTALVIEW_NANOSECONDS_SIZE 4

static unsigned
parse_nsmequities_totalview_nanoseconds(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    uint64_t counted = tvb_get_ntohl(tvb, offset);

    proto_tree_add_item(tree, hf_nsmequities_totalview_nanoseconds, tvb, offset, NSMEQUITIES_TOTALVIEW_NANOSECONDS_SIZE, ENC_TIME_NSECS | ENC_BIG_ENDIAN);

    if (nsmequities_totalview_pref_read_nanoseconds) {
        /* The second the feed established composes the time of day */
        nstime_t time = {
            .secs = (time_t)(nsmequities_totalview_anchor + counted / 1000000000),
            .nsecs = (int)(counted % 1000000000) * 1,
        };

        nstime_t instant;

        nsmequities_totalview_utc(pinfo, (uint64_t)time.secs, (uint32_t)time.nsecs, &instant);

        proto_item *reading = proto_tree_add_time(tree, hf_nsmequities_totalview_utc, tvb, offset, NSMEQUITIES_TOTALVIEW_NANOSECONDS_SIZE, &instant);

        proto_item_set_generated(reading);

        /* The span since midnight the two together count out */
        uint64_t total = nsmequities_totalview_anchor * 1000000000 + counted;

        proto_tree *readings = proto_item_add_subtree(reading, ett_nsmequities_totalview_timestamp);

        char clock[32];

        nsmequities_totalview_time_of_day_label(clock, sizeof(clock), &time);

        proto_item_set_generated(proto_tree_add_time_format_value(readings, hf_nsmequities_totalview_time_of_day, tvb, offset, NSMEQUITIES_TOTALVIEW_NANOSECONDS_SIZE, &time, "%s", clock));
        proto_item_set_generated(proto_tree_add_time(readings, hf_nsmequities_totalview_local, tvb, offset, NSMEQUITIES_TOTALVIEW_NANOSECONDS_SIZE, &instant));
        proto_tree_add_uint64(readings, hf_nsmequities_totalview_elapsed_nanoseconds, tvb, offset, NSMEQUITIES_TOTALVIEW_NANOSECONDS_SIZE, total);

    }

    return offset + NSMEQUITIES_TOTALVIEW_NANOSECONDS_SIZE;
}

/* Near Execution Price */
#define NSMEQUITIES_TOTALVIEW_NEAR_EXECUTION_PRICE_SIZE 4

static unsigned
parse_nsmequities_totalview_near_execution_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_near_execution_price, tvb, offset, NSMEQUITIES_TOTALVIEW_NEAR_EXECUTION_PRICE_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_NEAR_EXECUTION_PRICE_SIZE;
}

/* Near Execution Time */
#define NSMEQUITIES_TOTALVIEW_NEAR_EXECUTION_TIME_SIZE 8

static unsigned
parse_nsmequities_totalview_near_execution_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_near_execution_time, tvb, offset, NSMEQUITIES_TOTALVIEW_NEAR_EXECUTION_TIME_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_NEAR_EXECUTION_TIME_SIZE;
}

/* Near Execution Time V502026 */
#define NSMEQUITIES_TOTALVIEW_NEAR_EXECUTION_TIME_V502026_SIZE 8

static unsigned
parse_nsmequities_totalview_near_execution_time_v502026(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    uint64_t counted = tvb_get_ntoh64(tvb, offset);

    if (!nsmequities_totalview_pref_read_nearexecutiontime) {
        proto_tree_add_uint64(tree, hf_nsmequities_totalview_elapsed_nanoseconds, tvb, offset, NSMEQUITIES_TOTALVIEW_NEAR_EXECUTION_TIME_V502026_SIZE, counted);

        return offset + NSMEQUITIES_TOTALVIEW_NEAR_EXECUTION_TIME_V502026_SIZE;
    }

    nstime_t time = {
        .secs = (time_t)(counted / 1000000000),
        .nsecs = (int)(counted % 1000000000) * 1,
    };

    nstime_t instant;

    nsmequities_totalview_utc(pinfo, (uint64_t)time.secs, (uint32_t)time.nsecs, &instant);

    /* The instant reads unambiguously, the time of day it was sent at does not */
    proto_item *reading = proto_tree_add_time(tree, hf_nsmequities_totalview_near_execution_time_v502026, tvb, offset, NSMEQUITIES_TOTALVIEW_NEAR_EXECUTION_TIME_V502026_SIZE, &instant);

    proto_tree *readings = proto_item_add_subtree(reading, ett_nsmequities_totalview_timestamp);

    char clock[32];

    nsmequities_totalview_time_of_day_label(clock, sizeof(clock), &time);

    proto_item_set_generated(proto_tree_add_time_format_value(readings, hf_nsmequities_totalview_time_of_day, tvb, offset, NSMEQUITIES_TOTALVIEW_NEAR_EXECUTION_TIME_V502026_SIZE, &time, "%s", clock));
    proto_item_set_generated(proto_tree_add_time(readings, hf_nsmequities_totalview_local, tvb, offset, NSMEQUITIES_TOTALVIEW_NEAR_EXECUTION_TIME_V502026_SIZE, &instant));
    proto_tree_add_uint64(readings, hf_nsmequities_totalview_elapsed_nanoseconds, tvb, offset, NSMEQUITIES_TOTALVIEW_NEAR_EXECUTION_TIME_V502026_SIZE, counted);

    return offset + NSMEQUITIES_TOTALVIEW_NEAR_EXECUTION_TIME_V502026_SIZE;
}

/* Near Price */
#define NSMEQUITIES_TOTALVIEW_NEAR_PRICE_SIZE 4

static unsigned
parse_nsmequities_totalview_near_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_near_price, tvb, offset, NSMEQUITIES_TOTALVIEW_NEAR_PRICE_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_NEAR_PRICE_SIZE;
}

/* Near Price V32 */
#define NSMEQUITIES_TOTALVIEW_NEAR_PRICE_V32_SIZE 10

static unsigned
parse_nsmequities_totalview_near_price_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_NEAR_PRICE_V32_SIZE)) {
        proto_tree_add_double_format_value(tree, hf_nsmequities_totalview_near_price_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_NEAR_PRICE_V32_SIZE, 0.0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_NEAR_PRICE_V32_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_NEAR_PRICE_V32_SIZE, ENC_ASCII);

    double value = (double)strtoll(text, NULL, 10) / 1e4;

    proto_tree_add_double_format_value(tree, hf_nsmequities_totalview_near_price_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_NEAR_PRICE_V32_SIZE, value, "%.4f", value);

    return offset + NSMEQUITIES_TOTALVIEW_NEAR_PRICE_V32_SIZE;
}

/* New Order Reference Number */
#define NSMEQUITIES_TOTALVIEW_NEW_ORDER_REFERENCE_NUMBER_SIZE 8

static unsigned
parse_nsmequities_totalview_new_order_reference_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_new_order_reference_number, tvb, offset, NSMEQUITIES_TOTALVIEW_NEW_ORDER_REFERENCE_NUMBER_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_NEW_ORDER_REFERENCE_NUMBER_SIZE;
}

/* New Order Reference Number V32 */
#define NSMEQUITIES_TOTALVIEW_NEW_ORDER_REFERENCE_NUMBER_V32_SIZE 12

static unsigned
parse_nsmequities_totalview_new_order_reference_number_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_NEW_ORDER_REFERENCE_NUMBER_V32_SIZE)) {
        proto_tree_add_uint64_format_value(tree, hf_nsmequities_totalview_new_order_reference_number_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_NEW_ORDER_REFERENCE_NUMBER_V32_SIZE, 0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_NEW_ORDER_REFERENCE_NUMBER_V32_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_NEW_ORDER_REFERENCE_NUMBER_V32_SIZE, ENC_ASCII);

    uint64_t value = (uint64_t)strtoull(text, NULL, 10);

    proto_tree_add_uint64(tree, hf_nsmequities_totalview_new_order_reference_number_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_NEW_ORDER_REFERENCE_NUMBER_V32_SIZE, value);

    return offset + NSMEQUITIES_TOTALVIEW_NEW_ORDER_REFERENCE_NUMBER_V32_SIZE;
}

/* Open Eligibility Status */
#define NSMEQUITIES_TOTALVIEW_OPEN_ELIGIBILITY_STATUS_SIZE 1

static const value_string nsmequities_totalview_open_eligibility_status_vals[] = {
    { 'N', "Not Eligible" },
    { 'Y', "Eligible" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_open_eligibility_status(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_open_eligibility_status, tvb, offset, NSMEQUITIES_TOTALVIEW_OPEN_ELIGIBILITY_STATUS_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_OPEN_ELIGIBILITY_STATUS_SIZE;
}

/* Operational Halt Action */
#define NSMEQUITIES_TOTALVIEW_OPERATIONAL_HALT_ACTION_SIZE 1

static const value_string nsmequities_totalview_operational_halt_action_vals[] = {
    { 'H', "Halted" },
    { 'T', "Trading Resumed" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_operational_halt_action(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_operational_halt_action, tvb, offset, NSMEQUITIES_TOTALVIEW_OPERATIONAL_HALT_ACTION_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_OPERATIONAL_HALT_ACTION_SIZE;
}

/* Order Reference Number */
#define NSMEQUITIES_TOTALVIEW_ORDER_REFERENCE_NUMBER_SIZE 8

static unsigned
parse_nsmequities_totalview_order_reference_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_order_reference_number, tvb, offset, NSMEQUITIES_TOTALVIEW_ORDER_REFERENCE_NUMBER_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_ORDER_REFERENCE_NUMBER_SIZE;
}

/* Order Reference Number V32 */
#define NSMEQUITIES_TOTALVIEW_ORDER_REFERENCE_NUMBER_V32_SIZE 12

static unsigned
parse_nsmequities_totalview_order_reference_number_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_ORDER_REFERENCE_NUMBER_V32_SIZE)) {
        proto_tree_add_uint64_format_value(tree, hf_nsmequities_totalview_order_reference_number_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_ORDER_REFERENCE_NUMBER_V32_SIZE, 0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_ORDER_REFERENCE_NUMBER_V32_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_ORDER_REFERENCE_NUMBER_V32_SIZE, ENC_ASCII);

    uint64_t value = (uint64_t)strtoull(text, NULL, 10);

    proto_tree_add_uint64(tree, hf_nsmequities_totalview_order_reference_number_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_ORDER_REFERENCE_NUMBER_V32_SIZE, value);

    return offset + NSMEQUITIES_TOTALVIEW_ORDER_REFERENCE_NUMBER_V32_SIZE;
}

/* Order Reference Number V30 */
#define NSMEQUITIES_TOTALVIEW_ORDER_REFERENCE_NUMBER_V30_SIZE 9

static unsigned
parse_nsmequities_totalview_order_reference_number_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_ORDER_REFERENCE_NUMBER_V30_SIZE)) {
        proto_tree_add_uint64_format_value(tree, hf_nsmequities_totalview_order_reference_number_v30, tvb, offset, NSMEQUITIES_TOTALVIEW_ORDER_REFERENCE_NUMBER_V30_SIZE, 0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_ORDER_REFERENCE_NUMBER_V30_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_ORDER_REFERENCE_NUMBER_V30_SIZE, ENC_ASCII);

    uint64_t value = (uint64_t)strtoull(text, NULL, 10);

    proto_tree_add_uint64(tree, hf_nsmequities_totalview_order_reference_number_v30, tvb, offset, NSMEQUITIES_TOTALVIEW_ORDER_REFERENCE_NUMBER_V30_SIZE, value);

    return offset + NSMEQUITIES_TOTALVIEW_ORDER_REFERENCE_NUMBER_V30_SIZE;
}

/* Original Order Reference Number */
#define NSMEQUITIES_TOTALVIEW_ORIGINAL_ORDER_REFERENCE_NUMBER_SIZE 8

static unsigned
parse_nsmequities_totalview_original_order_reference_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_original_order_reference_number, tvb, offset, NSMEQUITIES_TOTALVIEW_ORIGINAL_ORDER_REFERENCE_NUMBER_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_ORIGINAL_ORDER_REFERENCE_NUMBER_SIZE;
}

/* Original Order Reference Number V32 */
#define NSMEQUITIES_TOTALVIEW_ORIGINAL_ORDER_REFERENCE_NUMBER_V32_SIZE 12

static unsigned
parse_nsmequities_totalview_original_order_reference_number_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_ORIGINAL_ORDER_REFERENCE_NUMBER_V32_SIZE)) {
        proto_tree_add_uint64_format_value(tree, hf_nsmequities_totalview_original_order_reference_number_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_ORIGINAL_ORDER_REFERENCE_NUMBER_V32_SIZE, 0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_ORIGINAL_ORDER_REFERENCE_NUMBER_V32_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_ORIGINAL_ORDER_REFERENCE_NUMBER_V32_SIZE, ENC_ASCII);

    uint64_t value = (uint64_t)strtoull(text, NULL, 10);

    proto_tree_add_uint64(tree, hf_nsmequities_totalview_original_order_reference_number_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_ORIGINAL_ORDER_REFERENCE_NUMBER_V32_SIZE, value);

    return offset + NSMEQUITIES_TOTALVIEW_ORIGINAL_ORDER_REFERENCE_NUMBER_V32_SIZE;
}

/* Packet Length */
#define NSMEQUITIES_TOTALVIEW_PACKET_LENGTH_SIZE 2

static unsigned
parse_nsmequities_totalview_packet_length(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_packet_length, tvb, offset, NSMEQUITIES_TOTALVIEW_PACKET_LENGTH_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_PACKET_LENGTH_SIZE;
}

/* Paired Shares */
#define NSMEQUITIES_TOTALVIEW_PAIRED_SHARES_SIZE 8

static unsigned
parse_nsmequities_totalview_paired_shares(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_paired_shares, tvb, offset, NSMEQUITIES_TOTALVIEW_PAIRED_SHARES_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_PAIRED_SHARES_SIZE;
}

/* Paired Shares V32 */
#define NSMEQUITIES_TOTALVIEW_PAIRED_SHARES_V32_SIZE 9

static unsigned
parse_nsmequities_totalview_paired_shares_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_PAIRED_SHARES_V32_SIZE)) {
        proto_tree_add_uint64_format_value(tree, hf_nsmequities_totalview_paired_shares_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_PAIRED_SHARES_V32_SIZE, 0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_PAIRED_SHARES_V32_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_PAIRED_SHARES_V32_SIZE, ENC_ASCII);

    uint64_t value = (uint64_t)strtoull(text, NULL, 10);

    proto_tree_add_uint64(tree, hf_nsmequities_totalview_paired_shares_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_PAIRED_SHARES_V32_SIZE, value);

    return offset + NSMEQUITIES_TOTALVIEW_PAIRED_SHARES_V32_SIZE;
}

/* Password */
#define NSMEQUITIES_TOTALVIEW_PASSWORD_SIZE 10

static unsigned
parse_nsmequities_totalview_password(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    char *text = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_PASSWORD_SIZE, ENC_ASCII);

    /* The spaces filling the field out are no part of the value */
    text = g_strchomp(text);

    proto_tree_add_string(tree, hf_nsmequities_totalview_password, tvb, offset, NSMEQUITIES_TOTALVIEW_PASSWORD_SIZE, text);

    return offset + NSMEQUITIES_TOTALVIEW_PASSWORD_SIZE;
}

/* Password V32 */
#define NSMEQUITIES_TOTALVIEW_PASSWORD_V32_SIZE 10

static unsigned
parse_nsmequities_totalview_password_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    char *text = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_PASSWORD_V32_SIZE, ENC_ASCII);

    /* The spaces filling the field out are no part of the value */
    text = g_strchomp(text);

    proto_tree_add_string(tree, hf_nsmequities_totalview_password_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_PASSWORD_V32_SIZE, text);

    return offset + NSMEQUITIES_TOTALVIEW_PASSWORD_V32_SIZE;
}

/* Price */
#define NSMEQUITIES_TOTALVIEW_PRICE_SIZE 4

static unsigned
parse_nsmequities_totalview_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_price, tvb, offset, NSMEQUITIES_TOTALVIEW_PRICE_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_PRICE_SIZE;
}

/* Price V32 */
#define NSMEQUITIES_TOTALVIEW_PRICE_V32_SIZE 10

static unsigned
parse_nsmequities_totalview_price_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_PRICE_V32_SIZE)) {
        proto_tree_add_double_format_value(tree, hf_nsmequities_totalview_price_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_PRICE_V32_SIZE, 0.0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_PRICE_V32_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_PRICE_V32_SIZE, ENC_ASCII);

    double value = (double)strtoll(text, NULL, 10) / 1e4;

    proto_tree_add_double_format_value(tree, hf_nsmequities_totalview_price_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_PRICE_V32_SIZE, value, "%.4f", value);

    return offset + NSMEQUITIES_TOTALVIEW_PRICE_V32_SIZE;
}

/* Price V10 */
#define NSMEQUITIES_TOTALVIEW_PRICE_V10_SIZE 20

static unsigned
parse_nsmequities_totalview_price_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_PRICE_V10_SIZE, ENC_ASCII);

    const char *shown = nsmequities_totalview_decimal_text(pinfo->pool, text);
    double value = strtod(text, NULL);

    if (shown == NULL) {
        shown = "No Value";
    }

    proto_tree_add_double_format_value(tree, hf_nsmequities_totalview_price_v10, tvb, offset, NSMEQUITIES_TOTALVIEW_PRICE_V10_SIZE, value, "%s", shown);

    return offset + NSMEQUITIES_TOTALVIEW_PRICE_V10_SIZE;
}

/* Price Variation Indicator */
#define NSMEQUITIES_TOTALVIEW_PRICE_VARIATION_INDICATOR_SIZE 1

static const value_string nsmequities_totalview_price_variation_indicator_vals[] = {
    { 'L', "Less Than 1 Percent" },
    { '1', "Less Than 2 Percent" },
    { '2', "Less Than 3 Percent" },
    { '3', "Less Than 4 Percent" },
    { '4', "Less Than 5 Percent" },
    { '5', "Less Than 6 Percent" },
    { '6', "Less Than 7 Percent" },
    { '7', "Less Than 8 Percent" },
    { '8', "Less Than 9 Percent" },
    { '9', "Less Than 10 Percent" },
    { 'A', "Less Than 20 Percent" },
    { 'B', "Less Than 30 Percent" },
    { 'C', "More Than 30 Percent" },
    { ' ', "Not Available" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_price_variation_indicator(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_price_variation_indicator, tvb, offset, NSMEQUITIES_TOTALVIEW_PRICE_VARIATION_INDICATOR_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_PRICE_VARIATION_INDICATOR_SIZE;
}

/* Primary Market Maker */
#define NSMEQUITIES_TOTALVIEW_PRIMARY_MARKET_MAKER_SIZE 1

static const value_string nsmequities_totalview_primary_market_maker_vals[] = {
    { 'Y', "Primary" },
    { 'N', "Non Primary" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_primary_market_maker(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_primary_market_maker, tvb, offset, NSMEQUITIES_TOTALVIEW_PRIMARY_MARKET_MAKER_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_PRIMARY_MARKET_MAKER_SIZE;
}

/* Printable */
#define NSMEQUITIES_TOTALVIEW_PRINTABLE_SIZE 1

static const value_string nsmequities_totalview_printable_vals[] = {
    { 'N', "No" },
    { 'Y', "Yes" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_printable(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_printable, tvb, offset, NSMEQUITIES_TOTALVIEW_PRINTABLE_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_PRINTABLE_SIZE;
}

/* Reason */
#define NSMEQUITIES_TOTALVIEW_REASON_SIZE 4

static const string_string nsmequities_totalview_reason_vals[] = {
    { "T1", "Halt News Pending" },
    { "T2", "Halt News Disseminated" },
    { "T5", "Single Security Trading Pause In Effect" },
    { "T6", "Regulatory Halt Extraordinary Market Activity" },
    { "T8", "Halt Etf" },
    { "T12", "Trading Halted For Information Requested" },
    { "H4", "Halt Non Compliance" },
    { "H9", "Halt Filings Not Current" },
    { "H10", "Halt Sec Trading Suspension" },
    { "H11", "Halt Regulatory Concern" },
    { "O1", "Operations Halt" },
    { "LUDP", "Volatility Trading Pause" },
    { "LUDS", "Volatility Trading Pause Straddle Condition" },
    { "MWC1", "Market Wide Circuit Breaker Halt Level One" },
    { "MWC2", "Market Wide Circuit Breaker Halt Level Two" },
    { "MWC3", "Market Wide Circuit Breaker Halt Level Three" },
    { "MWC0", "Market Wide Circuit Breaker Halt Carry Over" },
    { "IPO1", "Ipo Issue Not Yet Trading" },
    { "M1", "Corporate Action" },
    { "M2", "Quotation Not Available" },
    { "T3", "News And Resumption Times" },
    { "T7", "Single Security Trading Pause Quotation Only Period" },
    { "R4", "Qualifications Issues Reviewed" },
    { "R9", "Filing Requirements Satisfied" },
    { "C3", "Issuer News Not Forthcoming" },
    { "C4", "Qualifications Halt Ended" },
    { "C9", "Qualifications Halt Concluded" },
    { "C11", "Trade Halt Concluded" },
    { "MWCQ", "Market Wide Circuit Breaker Resumption" },
    { "R1", "New Issue Available" },
    { "R2", "Issue Available" },
    { "IPOQ", "Ipo Security Released For Quotation" },
    { "IPOE", "Ipo Security Positioning Window Extension" },
    { "", "Reason Not Available" },
    { NULL, NULL }
};

static unsigned
parse_nsmequities_totalview_reason(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    char *value = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_REASON_SIZE, ENC_ASCII);

    /* Left justified and filled with spaces */
    value = g_strchomp(value);

    proto_tree_add_string_format_value(tree, hf_nsmequities_totalview_reason, tvb, offset, NSMEQUITIES_TOTALVIEW_REASON_SIZE, value,
        "%s", str_to_str_wmem(pinfo->pool, value, nsmequities_totalview_reason_vals, "Unknown (%s)"));

    return offset + NSMEQUITIES_TOTALVIEW_REASON_SIZE;
}

/* Reason Code */
#define NSMEQUITIES_TOTALVIEW_REASON_CODE_SIZE 4

static const string_string nsmequities_totalview_reason_code_vals[] = {
    { "T1", "Halt News Pending" },
    { "T2", "Halt News Disseminated" },
    { "T5", "Single Security Trading Pause In Effect" },
    { "T6", "Regulatory Halt Extraordinary Market Activity" },
    { "T8", "Halt Etf" },
    { "T12", "Trading Halted" },
    { "H4", "Halt Non Compliance" },
    { "H9", "Halt Filings Not Current" },
    { "H10", "Halt Sec Trading Suspension" },
    { "H11", "Halt Regulatory Concern" },
    { "O1", "Operations Halt" },
    { "LUDP", "Volatility Trading Pause" },
    { "LUDS", "Straddle Condition Trading Pause" },
    { "MWC1", "Circuit Breaker Halt Level 1" },
    { "MWC2", "Circuit Breaker Halt Level 2" },
    { "MWC3", "Circuit Breaker Halt Level 3" },
    { "MWC0", "Carry Over Circuit Breaker Halt" },
    { "IPO1", "Ipo Issue" },
    { "M1", "Corporate Action" },
    { "M2", "Not Available" },
    { "T3", "News And Resumption Times" },
    { "T7", "Trading Pause Quotation Only Period" },
    { "R4", "Qualifications Issues Resolved" },
    { "R9", "Filing Requirements Satisfied" },
    { "C3", "Issuer News Not Forthcoming" },
    { "C4", "Qualifications Halt Ended" },
    { "C9", "Qualifications Halt Concluded" },
    { "C11", "Trade Halt Concluded By Other Regulatory Authority" },
    { "MWCQ", "Market Wide Circuit Breaker Resumption" },
    { "R1", "New Issue Available" },
    { "R2", "Issue Available" },
    { "IPOQ", "Ipo Security Released" },
    { "IPOE", "Ipo Security Positioning Window Extension" },
    { "", "Reason Not Available" },
    { "", "Reason Not Available" },
    { NULL, NULL }
};

static unsigned
parse_nsmequities_totalview_reason_code(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    char *value = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_REASON_CODE_SIZE, ENC_ASCII);

    /* Left justified and filled with spaces */
    value = g_strchomp(value);

    proto_tree_add_string_format_value(tree, hf_nsmequities_totalview_reason_code, tvb, offset, NSMEQUITIES_TOTALVIEW_REASON_CODE_SIZE, value,
        "%s", str_to_str_wmem(pinfo->pool, value, nsmequities_totalview_reason_code_vals, "Unknown (%s)"));

    return offset + NSMEQUITIES_TOTALVIEW_REASON_CODE_SIZE;
}

/* Reg Sho Action */
#define NSMEQUITIES_TOTALVIEW_REG_SHO_ACTION_SIZE 1

static const value_string nsmequities_totalview_reg_sho_action_vals[] = {
    { '0', "No Price Test" },
    { '1', "Reg Sho Short Sale Price Test Restriction" },
    { '2', "Test Restriction Remains" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_reg_sho_action(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_reg_sho_action, tvb, offset, NSMEQUITIES_TOTALVIEW_REG_SHO_ACTION_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_REG_SHO_ACTION_SIZE;
}

/* Reject Reason Code */
#define NSMEQUITIES_TOTALVIEW_REJECT_REASON_CODE_SIZE 1

static const value_string nsmequities_totalview_reject_reason_code_vals[] = {
    { 'A', "Not Authorized" },
    { 'S', "Session Not Available" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_reject_reason_code(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_reject_reason_code, tvb, offset, NSMEQUITIES_TOTALVIEW_REJECT_REASON_CODE_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_REJECT_REASON_CODE_SIZE;
}

/* Requested Sequence Number */
#define NSMEQUITIES_TOTALVIEW_REQUESTED_SEQUENCE_NUMBER_SIZE 20

static unsigned
parse_nsmequities_totalview_requested_sequence_number(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_REQUESTED_SEQUENCE_NUMBER_SIZE)) {
        proto_tree_add_uint64_format_value(tree, hf_nsmequities_totalview_requested_sequence_number, tvb, offset, NSMEQUITIES_TOTALVIEW_REQUESTED_SEQUENCE_NUMBER_SIZE, 0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_REQUESTED_SEQUENCE_NUMBER_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_REQUESTED_SEQUENCE_NUMBER_SIZE, ENC_ASCII);

    uint64_t value = (uint64_t)strtoull(text, NULL, 10);

    proto_tree_add_uint64(tree, hf_nsmequities_totalview_requested_sequence_number, tvb, offset, NSMEQUITIES_TOTALVIEW_REQUESTED_SEQUENCE_NUMBER_SIZE, value);

    return offset + NSMEQUITIES_TOTALVIEW_REQUESTED_SEQUENCE_NUMBER_SIZE;
}

/* Requested Sequence Number V32 */
#define NSMEQUITIES_TOTALVIEW_REQUESTED_SEQUENCE_NUMBER_V32_SIZE 20

static unsigned
parse_nsmequities_totalview_requested_sequence_number_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_REQUESTED_SEQUENCE_NUMBER_V32_SIZE)) {
        proto_tree_add_uint64_format_value(tree, hf_nsmequities_totalview_requested_sequence_number_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_REQUESTED_SEQUENCE_NUMBER_V32_SIZE, 0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_REQUESTED_SEQUENCE_NUMBER_V32_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_REQUESTED_SEQUENCE_NUMBER_V32_SIZE, ENC_ASCII);

    uint64_t value = (uint64_t)strtoull(text, NULL, 10);

    proto_tree_add_uint64(tree, hf_nsmequities_totalview_requested_sequence_number_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_REQUESTED_SEQUENCE_NUMBER_V32_SIZE, value);

    return offset + NSMEQUITIES_TOTALVIEW_REQUESTED_SEQUENCE_NUMBER_V32_SIZE;
}

/* Requested Sequence Number V30 */
#define NSMEQUITIES_TOTALVIEW_REQUESTED_SEQUENCE_NUMBER_V30_SIZE 10

static unsigned
parse_nsmequities_totalview_requested_sequence_number_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_REQUESTED_SEQUENCE_NUMBER_V30_SIZE)) {
        proto_tree_add_uint64_format_value(tree, hf_nsmequities_totalview_requested_sequence_number_v30, tvb, offset, NSMEQUITIES_TOTALVIEW_REQUESTED_SEQUENCE_NUMBER_V30_SIZE, 0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_REQUESTED_SEQUENCE_NUMBER_V30_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_REQUESTED_SEQUENCE_NUMBER_V30_SIZE, ENC_ASCII);

    uint64_t value = (uint64_t)strtoull(text, NULL, 10);

    proto_tree_add_uint64(tree, hf_nsmequities_totalview_requested_sequence_number_v30, tvb, offset, NSMEQUITIES_TOTALVIEW_REQUESTED_SEQUENCE_NUMBER_V30_SIZE, value);

    return offset + NSMEQUITIES_TOTALVIEW_REQUESTED_SEQUENCE_NUMBER_V30_SIZE;
}

/* Requested Session */
#define NSMEQUITIES_TOTALVIEW_REQUESTED_SESSION_SIZE 10

static unsigned
parse_nsmequities_totalview_requested_session(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    char *text = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_REQUESTED_SESSION_SIZE, ENC_ASCII);

    /* The spaces filling the field out are no part of the value */
    text = g_strchug(text);

    proto_tree_add_string(tree, hf_nsmequities_totalview_requested_session, tvb, offset, NSMEQUITIES_TOTALVIEW_REQUESTED_SESSION_SIZE, text);

    return offset + NSMEQUITIES_TOTALVIEW_REQUESTED_SESSION_SIZE;
}

/* Requested Session V32 */
#define NSMEQUITIES_TOTALVIEW_REQUESTED_SESSION_V32_SIZE 10

static unsigned
parse_nsmequities_totalview_requested_session_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    char *text = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_REQUESTED_SESSION_V32_SIZE, ENC_ASCII);

    /* The spaces filling the field out are no part of the value */
    text = g_strchug(text);

    proto_tree_add_string(tree, hf_nsmequities_totalview_requested_session_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_REQUESTED_SESSION_V32_SIZE, text);

    return offset + NSMEQUITIES_TOTALVIEW_REQUESTED_SESSION_V32_SIZE;
}

/* Reserved */
#define NSMEQUITIES_TOTALVIEW_RESERVED_SIZE 1

static unsigned
parse_nsmequities_totalview_reserved(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    if (nsmequities_totalview_show_padding) {
        proto_tree_add_item(tree, hf_nsmequities_totalview_reserved, tvb, offset, NSMEQUITIES_TOTALVIEW_RESERVED_SIZE, ENC_NA);
    }

    return offset + NSMEQUITIES_TOTALVIEW_RESERVED_SIZE;
}

/* Reserved 1 */
#define NSMEQUITIES_TOTALVIEW_RESERVED_1_SIZE 1

static unsigned
parse_nsmequities_totalview_reserved_1(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_reserved_1, tvb, offset, NSMEQUITIES_TOTALVIEW_RESERVED_1_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_RESERVED_1_SIZE;
}

/* Round Lot Size */
#define NSMEQUITIES_TOTALVIEW_ROUND_LOT_SIZE_SIZE 4

static unsigned
parse_nsmequities_totalview_round_lot_size(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_round_lot_size, tvb, offset, NSMEQUITIES_TOTALVIEW_ROUND_LOT_SIZE_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_ROUND_LOT_SIZE_SIZE;
}

/* Round Lot Size V32 */
#define NSMEQUITIES_TOTALVIEW_ROUND_LOT_SIZE_V32_SIZE 6

static unsigned
parse_nsmequities_totalview_round_lot_size_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_ROUND_LOT_SIZE_V32_SIZE)) {
        proto_tree_add_uint64_format_value(tree, hf_nsmequities_totalview_round_lot_size_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_ROUND_LOT_SIZE_V32_SIZE, 0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_ROUND_LOT_SIZE_V32_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_ROUND_LOT_SIZE_V32_SIZE, ENC_ASCII);

    uint64_t value = (uint64_t)strtoull(text, NULL, 10);

    proto_tree_add_uint64(tree, hf_nsmequities_totalview_round_lot_size_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_ROUND_LOT_SIZE_V32_SIZE, value);

    return offset + NSMEQUITIES_TOTALVIEW_ROUND_LOT_SIZE_V32_SIZE;
}

/* Round Lots Only */
#define NSMEQUITIES_TOTALVIEW_ROUND_LOTS_ONLY_SIZE 1

static const value_string nsmequities_totalview_round_lots_only_vals[] = {
    { 'Y', "Yes" },
    { 'N', "No" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_round_lots_only(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_round_lots_only, tvb, offset, NSMEQUITIES_TOTALVIEW_ROUND_LOTS_ONLY_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_ROUND_LOTS_ONLY_SIZE;
}

/* Second */
#define NSMEQUITIES_TOTALVIEW_SECOND_SIZE 4

static unsigned
parse_nsmequities_totalview_second(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    uint64_t seconds = tvb_get_ntohl(tvb, offset);

    /* The messages after it count from this second */
    nsmequities_totalview_anchor_set(pinfo, seconds);

    if (!nsmequities_totalview_pref_read_second) {
        proto_tree_add_uint64(tree, hf_nsmequities_totalview_elapsed_seconds, tvb, offset, NSMEQUITIES_TOTALVIEW_SECOND_SIZE, seconds);

        return offset + NSMEQUITIES_TOTALVIEW_SECOND_SIZE;
    }

    nstime_t time = {
        .secs = (time_t)(seconds / 1),
        .nsecs = (int)(seconds % 1) * 1000000000,
    };

    nstime_t instant;

    nsmequities_totalview_utc(pinfo, (uint64_t)time.secs, (uint32_t)time.nsecs, &instant);

    /* The instant reads unambiguously, the time of day it was sent at does not */
    proto_item *reading = proto_tree_add_time(tree, hf_nsmequities_totalview_second, tvb, offset, NSMEQUITIES_TOTALVIEW_SECOND_SIZE, &instant);

    proto_tree *readings = proto_item_add_subtree(reading, ett_nsmequities_totalview_timestamp);

    char clock[32];

    nsmequities_totalview_time_of_day_label(clock, sizeof(clock), &time);

    proto_item_set_generated(proto_tree_add_time_format_value(readings, hf_nsmequities_totalview_time_of_day, tvb, offset, NSMEQUITIES_TOTALVIEW_SECOND_SIZE, &time, "%s", clock));
    proto_item_set_generated(proto_tree_add_time(readings, hf_nsmequities_totalview_local, tvb, offset, NSMEQUITIES_TOTALVIEW_SECOND_SIZE, &instant));
    proto_tree_add_uint64(readings, hf_nsmequities_totalview_elapsed_seconds, tvb, offset, NSMEQUITIES_TOTALVIEW_SECOND_SIZE, seconds);

    return offset + NSMEQUITIES_TOTALVIEW_SECOND_SIZE;
}

/* Second V32 */
#define NSMEQUITIES_TOTALVIEW_SECOND_V32_SIZE 5

static unsigned
parse_nsmequities_totalview_second_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_SECOND_V32_SIZE, ENC_ASCII);

    uint64_t seconds = (uint64_t)strtoull(text, NULL, 10);

    /* The messages after it count from this second */
    nsmequities_totalview_anchor_set(pinfo, seconds);

    if (!nsmequities_totalview_pref_read_second) {
        proto_tree_add_uint64(tree, hf_nsmequities_totalview_elapsed_seconds, tvb, offset, NSMEQUITIES_TOTALVIEW_SECOND_V32_SIZE, seconds);

        return offset + NSMEQUITIES_TOTALVIEW_SECOND_V32_SIZE;
    }

    nstime_t time = {
        .secs = (time_t)(seconds / 1),
        .nsecs = (int)(seconds % 1) * 1000000000,
    };

    nstime_t instant;

    nsmequities_totalview_utc(pinfo, (uint64_t)time.secs, (uint32_t)time.nsecs, &instant);

    /* The instant reads unambiguously, the time of day it was sent at does not */
    proto_item *reading = proto_tree_add_time(tree, hf_nsmequities_totalview_second_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_SECOND_V32_SIZE, &instant);

    proto_tree *readings = proto_item_add_subtree(reading, ett_nsmequities_totalview_timestamp);

    char clock[32];

    nsmequities_totalview_time_of_day_label(clock, sizeof(clock), &time);

    proto_item_set_generated(proto_tree_add_time_format_value(readings, hf_nsmequities_totalview_time_of_day, tvb, offset, NSMEQUITIES_TOTALVIEW_SECOND_V32_SIZE, &time, "%s", clock));
    proto_item_set_generated(proto_tree_add_time(readings, hf_nsmequities_totalview_local, tvb, offset, NSMEQUITIES_TOTALVIEW_SECOND_V32_SIZE, &instant));
    proto_tree_add_uint64(readings, hf_nsmequities_totalview_elapsed_seconds, tvb, offset, NSMEQUITIES_TOTALVIEW_SECOND_V32_SIZE, seconds);

    return offset + NSMEQUITIES_TOTALVIEW_SECOND_V32_SIZE;
}

/* Sequence Number */
#define NSMEQUITIES_TOTALVIEW_SEQUENCE_NUMBER_SIZE 8

static unsigned
parse_nsmequities_totalview_sequence_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_sequence_number, tvb, offset, NSMEQUITIES_TOTALVIEW_SEQUENCE_NUMBER_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_SEQUENCE_NUMBER_SIZE;
}

/* Sequence Number V30 */
#define NSMEQUITIES_TOTALVIEW_SEQUENCE_NUMBER_V30_SIZE 4

static unsigned
parse_nsmequities_totalview_sequence_number_v30(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_sequence_number_v30, tvb, offset, NSMEQUITIES_TOTALVIEW_SEQUENCE_NUMBER_V30_SIZE, ENC_LITTLE_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_SEQUENCE_NUMBER_V30_SIZE;
}

/* Sequenced Message Type values the dispatch switches on */
#define NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_SYSTEM_EVENT                                       'S'
#define NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_DIRECTORY                                    'R'
#define NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_TRADING_ACTION                               'H'
#define NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR 'Y'
#define NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION                        'L'
#define NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_DECLINE_LEVEL                                 'V'
#define NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_STATUS_LEVEL                                  'W'
#define NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE                          'K'
#define NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_LULD_AUCTION_COLLAR                                'J'
#define NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_OPERATIONAL_HALT                                   'h'
#define NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION                      'A'
#define NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION                    'F'
#define NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED                                     'E'
#define NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE                          'C'
#define NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_CANCEL                                       'X'
#define NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_DELETE                                       'D'
#define NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_REPLACE                                      'U'
#define NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NON_CROSS_TRADE                                    'P'
#define NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_CROSS_TRADE                                        'Q'
#define NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_BROKEN_TRADE                                       'B'
#define NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR                      'I'
#define NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR                 'N'
#define NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_DIRECT_LISTING_WITH_CAPITAL_RAISE_PRICE_DISCOVERY  'O'
#define NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_TIMESTAMP                                          'T'

/* Sequenced Message Type */
#define NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_SIZE 1

static const value_string nsmequities_totalview_sequenced_message_type_vals[] = {
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR, "Reg Sho Short Sale Price Test Restricted Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_DECLINE_LEVEL, "Mwcb Decline Level Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_STATUS_LEVEL, "Mwcb Status Level Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE, "Ipo Quoting Period Update" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_LULD_AUCTION_COLLAR, "Luld Auction Collar Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_OPERATIONAL_HALT, "Operational Halt Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order No Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_REPLACE, "Order Replace Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NON_CROSS_TRADE, "Non Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR, "Retail Price Improvement Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_DIRECT_LISTING_WITH_CAPITAL_RAISE_PRICE_DISCOVERY, "Direct Listing With Capital Raise Price Discovery Message" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_sequenced_message_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_sequenced_message_type, tvb, offset, NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_SIZE;
}

/* Server Packet Type values the dispatch switches on */
#define NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET            '+'
#define NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET   'A'
#define NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET   'J'
#define NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET   'S'
#define NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SERVER_HEARTBEAT_PACKET 'H'
#define NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_END_OF_SESSION_PACKET   'Z'

/* Server Packet Type */
#define NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SIZE 1

static const value_string nsmequities_totalview_server_packet_type_vals[] = {
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET, "Debug Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET, "Login Accepted Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET, "Login Rejected Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET, "Sequenced Data Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SERVER_HEARTBEAT_PACKET, "Server Heartbeat Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_END_OF_SESSION_PACKET, "End Of Session Packet" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_server_packet_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_server_packet_type, tvb, offset, NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SIZE;
}

/* Session */
#define NSMEQUITIES_TOTALVIEW_SESSION_SIZE 10

static unsigned
parse_nsmequities_totalview_session(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_session, tvb, offset, NSMEQUITIES_TOTALVIEW_SESSION_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_SESSION_SIZE;
}

/* Session V30 */
#define NSMEQUITIES_TOTALVIEW_SESSION_V30_SIZE 10

static unsigned
parse_nsmequities_totalview_session_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    char *text = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_SESSION_V30_SIZE, ENC_ASCII);

    /* The spaces filling the field out are no part of the value */
    text = g_strchomp(text);

    proto_tree_add_string(tree, hf_nsmequities_totalview_session_v30, tvb, offset, NSMEQUITIES_TOTALVIEW_SESSION_V30_SIZE, text);

    return offset + NSMEQUITIES_TOTALVIEW_SESSION_V30_SIZE;
}

/* Shares */
#define NSMEQUITIES_TOTALVIEW_SHARES_SIZE 4

static unsigned
parse_nsmequities_totalview_shares(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_shares, tvb, offset, NSMEQUITIES_TOTALVIEW_SHARES_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_SHARES_SIZE;
}

/* Shares V32 */
#define NSMEQUITIES_TOTALVIEW_SHARES_V32_SIZE 6

static unsigned
parse_nsmequities_totalview_shares_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_SHARES_V32_SIZE)) {
        proto_tree_add_uint64_format_value(tree, hf_nsmequities_totalview_shares_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_SHARES_V32_SIZE, 0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_SHARES_V32_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_SHARES_V32_SIZE, ENC_ASCII);

    uint64_t value = (uint64_t)strtoull(text, NULL, 10);

    proto_tree_add_uint64(tree, hf_nsmequities_totalview_shares_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_SHARES_V32_SIZE, value);

    return offset + NSMEQUITIES_TOTALVIEW_SHARES_V32_SIZE;
}

/* Shares V10 */
#define NSMEQUITIES_TOTALVIEW_SHARES_V10_SIZE 9

static unsigned
parse_nsmequities_totalview_shares_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    /* Holds no value when every byte is a space */
    if (nsmequities_totalview_is_spaces(tvb, offset, NSMEQUITIES_TOTALVIEW_SHARES_V10_SIZE)) {
        proto_tree_add_uint64_format_value(tree, hf_nsmequities_totalview_shares_v10, tvb, offset, NSMEQUITIES_TOTALVIEW_SHARES_V10_SIZE, 0, "%s", "No Value");

        return offset + NSMEQUITIES_TOTALVIEW_SHARES_V10_SIZE;
    }

    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_SHARES_V10_SIZE, ENC_ASCII);

    uint64_t value = (uint64_t)strtoull(text, NULL, 10);

    proto_tree_add_uint64(tree, hf_nsmequities_totalview_shares_v10, tvb, offset, NSMEQUITIES_TOTALVIEW_SHARES_V10_SIZE, value);

    return offset + NSMEQUITIES_TOTALVIEW_SHARES_V10_SIZE;
}

/* Short Sale Threshold Indicator */
#define NSMEQUITIES_TOTALVIEW_SHORT_SALE_THRESHOLD_INDICATOR_SIZE 1

static const value_string nsmequities_totalview_short_sale_threshold_indicator_vals[] = {
    { 'Y', "Restricted" },
    { 'N', "Not Restricted" },
    { ' ', "Not Available" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_short_sale_threshold_indicator(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_short_sale_threshold_indicator, tvb, offset, NSMEQUITIES_TOTALVIEW_SHORT_SALE_THRESHOLD_INDICATOR_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_SHORT_SALE_THRESHOLD_INDICATOR_SIZE;
}

/* Side */
#define NSMEQUITIES_TOTALVIEW_SIDE_SIZE 1

static const value_string nsmequities_totalview_side_vals[] = {
    { 'B', "Buy" },
    { 'S', "Sell" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_side(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_side, tvb, offset, NSMEQUITIES_TOTALVIEW_SIDE_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_SIDE_SIZE;
}

/* Soup Lf */
#define NSMEQUITIES_TOTALVIEW_SOUP_LF_SIZE 1

static const value_string nsmequities_totalview_soup_lf_vals[] = {
    { 10, "Line Feed" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_soup_lf(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_soup_lf, tvb, offset, NSMEQUITIES_TOTALVIEW_SOUP_LF_SIZE, ENC_LITTLE_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_SOUP_LF_SIZE;
}

/* Stock */
#define NSMEQUITIES_TOTALVIEW_STOCK_SIZE 8

static unsigned
parse_nsmequities_totalview_stock(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    char *text = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_STOCK_SIZE, ENC_ASCII);

    /* The spaces filling the field out are no part of the value */
    text = g_strchomp(text);

    proto_tree_add_string(tree, hf_nsmequities_totalview_stock, tvb, offset, NSMEQUITIES_TOTALVIEW_STOCK_SIZE, text);

    return offset + NSMEQUITIES_TOTALVIEW_STOCK_SIZE;
}

/* Stock V40 */
#define NSMEQUITIES_TOTALVIEW_STOCK_V40_SIZE 6

static unsigned
parse_nsmequities_totalview_stock_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    char *text = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_STOCK_V40_SIZE, ENC_ASCII);

    /* The spaces filling the field out are no part of the value */
    text = g_strchomp(text);

    proto_tree_add_string(tree, hf_nsmequities_totalview_stock_v40, tvb, offset, NSMEQUITIES_TOTALVIEW_STOCK_V40_SIZE, text);

    return offset + NSMEQUITIES_TOTALVIEW_STOCK_V40_SIZE;
}

/* Stock Halted */
#define NSMEQUITIES_TOTALVIEW_STOCK_HALTED_SIZE 1

static const value_string nsmequities_totalview_stock_halted_vals[] = {
    { 'T', "Halted" },
    { 'F', "Trading" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_stock_halted(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_stock_halted, tvb, offset, NSMEQUITIES_TOTALVIEW_STOCK_HALTED_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_STOCK_HALTED_SIZE;
}

/* Stock Locate */
#define NSMEQUITIES_TOTALVIEW_STOCK_LOCATE_SIZE 2

static unsigned
parse_nsmequities_totalview_stock_locate(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_stock_locate, tvb, offset, NSMEQUITIES_TOTALVIEW_STOCK_LOCATE_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_STOCK_LOCATE_SIZE;
}

static unsigned
parse_nsmequities_totalview_text(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset, unsigned size)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_text, tvb, offset, size, ENC_ASCII);

    return offset + size;
}

/* Timestamp */
#define NSMEQUITIES_TOTALVIEW_TIMESTAMP_SIZE 6

static unsigned
parse_nsmequities_totalview_timestamp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    uint64_t counted = tvb_get_ntoh48(tvb, offset);

    if (!nsmequities_totalview_pref_read_timestamp) {
        proto_tree_add_uint64(tree, hf_nsmequities_totalview_elapsed_nanoseconds, tvb, offset, NSMEQUITIES_TOTALVIEW_TIMESTAMP_SIZE, counted);

        return offset + NSMEQUITIES_TOTALVIEW_TIMESTAMP_SIZE;
    }

    nstime_t time = {
        .secs = (time_t)(counted / 1000000000),
        .nsecs = (int)(counted % 1000000000) * 1,
    };

    nstime_t instant;

    nsmequities_totalview_utc(pinfo, (uint64_t)time.secs, (uint32_t)time.nsecs, &instant);

    /* The instant reads unambiguously, the time of day it was sent at does not */
    proto_item *reading = proto_tree_add_time(tree, hf_nsmequities_totalview_timestamp, tvb, offset, NSMEQUITIES_TOTALVIEW_TIMESTAMP_SIZE, &instant);

    proto_tree *readings = proto_item_add_subtree(reading, ett_nsmequities_totalview_timestamp);

    char clock[32];

    nsmequities_totalview_time_of_day_label(clock, sizeof(clock), &time);

    proto_item_set_generated(proto_tree_add_time_format_value(readings, hf_nsmequities_totalview_time_of_day, tvb, offset, NSMEQUITIES_TOTALVIEW_TIMESTAMP_SIZE, &time, "%s", clock));
    proto_item_set_generated(proto_tree_add_time(readings, hf_nsmequities_totalview_local, tvb, offset, NSMEQUITIES_TOTALVIEW_TIMESTAMP_SIZE, &instant));
    proto_tree_add_uint64(readings, hf_nsmequities_totalview_elapsed_nanoseconds, tvb, offset, NSMEQUITIES_TOTALVIEW_TIMESTAMP_SIZE, counted);

    return offset + NSMEQUITIES_TOTALVIEW_TIMESTAMP_SIZE;
}

/* Timestamp V20a */
#define NSMEQUITIES_TOTALVIEW_TIMESTAMP_V2_0A_SIZE 8

static unsigned
parse_nsmequities_totalview_timestamp_v20a(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_TIMESTAMP_V2_0A_SIZE, ENC_ASCII);

    uint64_t counted = (uint64_t)strtoull(text, NULL, 10);

    if (!nsmequities_totalview_pref_read_timestamp) {
        proto_tree_add_uint64(tree, hf_nsmequities_totalview_elapsed_milliseconds, tvb, offset, NSMEQUITIES_TOTALVIEW_TIMESTAMP_V2_0A_SIZE, counted);

        return offset + NSMEQUITIES_TOTALVIEW_TIMESTAMP_V2_0A_SIZE;
    }

    nstime_t time = {
        .secs = (time_t)(counted / 1000),
        .nsecs = (int)(counted % 1000) * 1000000,
    };

    nstime_t instant;

    nsmequities_totalview_utc(pinfo, (uint64_t)time.secs, (uint32_t)time.nsecs, &instant);

    /* The instant reads unambiguously, the time of day it was sent at does not */
    proto_item *reading = proto_tree_add_time(tree, hf_nsmequities_totalview_timestamp_v20a, tvb, offset, NSMEQUITIES_TOTALVIEW_TIMESTAMP_V2_0A_SIZE, &instant);

    proto_tree *readings = proto_item_add_subtree(reading, ett_nsmequities_totalview_timestamp);

    char clock[32];

    nsmequities_totalview_time_of_day_label(clock, sizeof(clock), &time);

    proto_item_set_generated(proto_tree_add_time_format_value(readings, hf_nsmequities_totalview_time_of_day, tvb, offset, NSMEQUITIES_TOTALVIEW_TIMESTAMP_V2_0A_SIZE, &time, "%s", clock));
    proto_item_set_generated(proto_tree_add_time(readings, hf_nsmequities_totalview_local, tvb, offset, NSMEQUITIES_TOTALVIEW_TIMESTAMP_V2_0A_SIZE, &instant));
    proto_tree_add_uint64(readings, hf_nsmequities_totalview_elapsed_milliseconds, tvb, offset, NSMEQUITIES_TOTALVIEW_TIMESTAMP_V2_0A_SIZE, counted);

    return offset + NSMEQUITIES_TOTALVIEW_TIMESTAMP_V2_0A_SIZE;
}

/* Timestamp V10 */
#define NSMEQUITIES_TOTALVIEW_TIMESTAMP_V10_SIZE 7

static unsigned
parse_nsmequities_totalview_timestamp_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    const char *text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_TIMESTAMP_V10_SIZE, ENC_ASCII);

    uint64_t counted = (uint64_t)strtoull(text, NULL, 10);

    if (!nsmequities_totalview_pref_read_timestamp) {
        proto_tree_add_uint64(tree, hf_nsmequities_totalview_elapsed_hundredths, tvb, offset, NSMEQUITIES_TOTALVIEW_TIMESTAMP_V10_SIZE, counted);

        return offset + NSMEQUITIES_TOTALVIEW_TIMESTAMP_V10_SIZE;
    }

    nstime_t time = {
        .secs = (time_t)(counted / 100),
        .nsecs = (int)(counted % 100) * 10000000,
    };

    nstime_t instant;

    nsmequities_totalview_utc(pinfo, (uint64_t)time.secs, (uint32_t)time.nsecs, &instant);

    /* The instant reads unambiguously, the time of day it was sent at does not */
    proto_item *reading = proto_tree_add_time(tree, hf_nsmequities_totalview_timestamp_v10, tvb, offset, NSMEQUITIES_TOTALVIEW_TIMESTAMP_V10_SIZE, &instant);

    proto_tree *readings = proto_item_add_subtree(reading, ett_nsmequities_totalview_timestamp);

    char clock[32];

    nsmequities_totalview_time_of_day_label(clock, sizeof(clock), &time);

    proto_item_set_generated(proto_tree_add_time_format_value(readings, hf_nsmequities_totalview_time_of_day, tvb, offset, NSMEQUITIES_TOTALVIEW_TIMESTAMP_V10_SIZE, &time, "%s", clock));
    proto_item_set_generated(proto_tree_add_time(readings, hf_nsmequities_totalview_local, tvb, offset, NSMEQUITIES_TOTALVIEW_TIMESTAMP_V10_SIZE, &instant));
    proto_tree_add_uint64(readings, hf_nsmequities_totalview_elapsed_hundredths, tvb, offset, NSMEQUITIES_TOTALVIEW_TIMESTAMP_V10_SIZE, counted);

    return offset + NSMEQUITIES_TOTALVIEW_TIMESTAMP_V10_SIZE;
}

/* Tracking Number */
#define NSMEQUITIES_TOTALVIEW_TRACKING_NUMBER_SIZE 2

static unsigned
parse_nsmequities_totalview_tracking_number(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_tracking_number, tvb, offset, NSMEQUITIES_TOTALVIEW_TRACKING_NUMBER_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_TRACKING_NUMBER_SIZE;
}

/* Trading State */
#define NSMEQUITIES_TOTALVIEW_TRADING_STATE_SIZE 1

static const value_string nsmequities_totalview_trading_state_vals[] = {
    { 'H', "Halted" },
    { 'P', "Paused" },
    { 'Q', "Quotation Only Period" },
    { 'T', "Trading" },
    { 'V', "Halted Or Paused On Nasdaq" },
    { 'R', "Quotation Only Period On Nasdaq" },
    { 0, NULL }
};

static unsigned
parse_nsmequities_totalview_trading_state(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_trading_state, tvb, offset, NSMEQUITIES_TOTALVIEW_TRADING_STATE_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_TRADING_STATE_SIZE;
}

static unsigned
parse_nsmequities_totalview_unsequenced_message(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset, unsigned size)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_unsequenced_message, tvb, offset, size, ENC_NA);

    return offset + size;
}

static unsigned
parse_nsmequities_totalview_unsequenced_message_v32(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset, unsigned size)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_unsequenced_message_v32, tvb, offset, size, ENC_NA);

    return offset + size;
}

/* Unsequenced Message Type */
#define NSMEQUITIES_TOTALVIEW_UNSEQUENCED_MESSAGE_TYPE_SIZE 1

static unsigned
parse_nsmequities_totalview_unsequenced_message_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_unsequenced_message_type, tvb, offset, NSMEQUITIES_TOTALVIEW_UNSEQUENCED_MESSAGE_TYPE_SIZE, ENC_ASCII);

    return offset + NSMEQUITIES_TOTALVIEW_UNSEQUENCED_MESSAGE_TYPE_SIZE;
}

/* Upper Auction Collar Price */
#define NSMEQUITIES_TOTALVIEW_UPPER_AUCTION_COLLAR_PRICE_SIZE 4

static unsigned
parse_nsmequities_totalview_upper_auction_collar_price(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_upper_auction_collar_price, tvb, offset, NSMEQUITIES_TOTALVIEW_UPPER_AUCTION_COLLAR_PRICE_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_UPPER_AUCTION_COLLAR_PRICE_SIZE;
}

/* Upper Price Range Collar */
#define NSMEQUITIES_TOTALVIEW_UPPER_PRICE_RANGE_COLLAR_SIZE 4

static unsigned
parse_nsmequities_totalview_upper_price_range_collar(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    proto_tree_add_item(tree, hf_nsmequities_totalview_upper_price_range_collar, tvb, offset, NSMEQUITIES_TOTALVIEW_UPPER_PRICE_RANGE_COLLAR_SIZE, ENC_BIG_ENDIAN);

    return offset + NSMEQUITIES_TOTALVIEW_UPPER_PRICE_RANGE_COLLAR_SIZE;
}

/* Username */
#define NSMEQUITIES_TOTALVIEW_USERNAME_SIZE 6

static unsigned
parse_nsmequities_totalview_username(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    char *text = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_USERNAME_SIZE, ENC_ASCII);

    /* The spaces filling the field out are no part of the value */
    text = g_strchomp(text);

    proto_tree_add_string(tree, hf_nsmequities_totalview_username, tvb, offset, NSMEQUITIES_TOTALVIEW_USERNAME_SIZE, text);

    return offset + NSMEQUITIES_TOTALVIEW_USERNAME_SIZE;
}

/* Username V32 */
#define NSMEQUITIES_TOTALVIEW_USERNAME_V32_SIZE 6

static unsigned
parse_nsmequities_totalview_username_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    char *text = (char *)tvb_get_string_enc(pinfo->pool, tvb, offset, NSMEQUITIES_TOTALVIEW_USERNAME_V32_SIZE, ENC_ASCII);

    /* The spaces filling the field out are no part of the value */
    text = g_strchomp(text);

    proto_tree_add_string(tree, hf_nsmequities_totalview_username_v32, tvb, offset, NSMEQUITIES_TOTALVIEW_USERNAME_V32_SIZE, text);

    return offset + NSMEQUITIES_TOTALVIEW_USERNAME_V32_SIZE;
}

/*
 * NsmEquities TotalView Structs
 */

/* Message and group dissect methods */
static unsigned dissect_nsmequities_totalview_client_packet_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_debug_packet(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_login_request_packet(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_unsequenced_data_packet(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_server_packet_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_login_accepted_packet(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_login_rejected_packet(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_sequenced_data_packet(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_system_event(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_stock_directory(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_stock_trading_action(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_reg_sho_short_sale_price_test_restricted_indicator(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_market_participant_position(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_mwcb_decline_level(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_mwcb_status_level(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_ipo_quoting_period_update(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_luld_auction_collar(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_operational_halt(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_add_order_no_mpid_attribution(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_add_order_with_mpid_attribution(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_executed(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_executed_with_price(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_cancel(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_delete(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_replace(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_non_cross_trade(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_cross_trade(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_broken_trade(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_net_order_imbalance_indicator(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_retail_price_improvement_indicator(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_direct_listing_with_capital_raise_price_discovery(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_message_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_sequenced_data_packet_v502026(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_stock_directory_v502026(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_luld_auction_collar_v502026(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_add_order_with_mpid_attribution_v502026(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_replace_v502026(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_direct_listing_with_capital_raise_price_discovery_v502026(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_message_header_v502026(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_login_accepted_packet_v502023(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_sequenced_data_packet_v502023(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_stock_directory_v502023(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_luld_auction_collar_v502023(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_add_order_with_mpid_attribution_v502023(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_replace_v502023(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_sequenced_data_packet_v502022(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_stock_directory_v502022(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_luld_auction_collar_v502022(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_add_order_with_mpid_attribution_v502022(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_replace_v502022(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_sequenced_data_packet_v502018(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_stock_directory_v502018(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_luld_auction_collar_v502018(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_add_order_with_mpid_attribution_v502018(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_replace_v502018(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_sequenced_data_packet_v502017(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_stock_directory_v502017(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_luld_auction_collar_v502017(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_add_order_with_mpid_attribution_v502017(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_replace_v502017(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_retail_interest(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_sequenced_data_packet_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_timestamp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_system_event_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_stock_directory_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_stock_trading_action_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_reg_sho_short_sale_price_test_restricted_indicator_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_market_participant_position_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_add_order(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_add_order_with_mpid(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_executed_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_executed_with_price_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_cancel_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_delete_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_replace_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_trade(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_cross_trade_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_broken_trade_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_net_order_imbalance_indicator_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_retail_price_improvement_indicator_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_client_packet_header_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_debug_packet_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_login_request_packet_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_unsequenced_data_packet_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_server_packet_header_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_login_accepted_packet_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_sequenced_data_packet_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_sequenced_message_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_seconds(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_milliseconds(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_system_event_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_stock_directory_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_stock_trading_action_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_reg_sho_short_sale_price_test_restricted_indicator_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_market_participant_position_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_add_order_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_add_order_with_mpid_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_executed_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_executed_with_price_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_cancel_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_delete_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_replace_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_trade_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_cross_trade_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_broken_trade_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_net_order_imbalance_indicator_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_retail_price_improvement_indicator_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_system_event_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_stock_directory_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_stock_trading_action_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_reg_sho_short_sale_price_test_restricted_indicator_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_market_participant_position_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_executed_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_executed_with_price_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_cancel_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_delete_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_replace_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_cross_trade_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_broken_trade_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_net_order_imbalance_indicator_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_retail_price_improvement_indicator_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_sequenced_data_packet_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_system_event_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_stock_directory_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_stock_trading_action_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_market_participant_position_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_add_order_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_add_order_with_mpid_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_executed_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_executed_with_price_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_cancel_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_delete_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_replace_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_trade_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_cross_trade_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_broken_trade_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_net_order_imbalance_indicator_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_sequenced_data_packet_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_stock_directory_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_stock_trading_action_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_market_participant_position_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_add_order_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_add_order_with_mpid_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_trade_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_cross_trade_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_net_order_imbalance_indicator_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_system_event_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_stock_directory_v31_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_stock_trading_action_v31_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_market_participant_position_v31_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_executed_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_executed_with_price_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_cancel_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_delete_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_replace_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_cross_trade_v31_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_broken_trade_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_net_order_imbalance_indicator_v31_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_sequenced_data_packet_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_add_order_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_replace_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_display(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_system_event_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_stock_directory_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_stock_trading_action_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_market_participant_position_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_executed_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_executed_with_price_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_cancel_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_delete_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_replace_v31f_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_cross_trade_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_broken_trade_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_net_order_imbalance_indicator_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_sequenced_data_packet_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_system_event_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_stock_directory_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_stock_trading_action_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_market_participant_position_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_add_order_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_executed_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_executed_with_price_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_cancel_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_delete_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_replace_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_display_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_cross_trade_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_broken_trade_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_net_order_imbalance_indicator_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_login_request_packet_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_login_accepted_packet_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_sequenced_data_packet_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_add_order_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_add_order_with_mpid_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_executed_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_executed_with_price_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_cancel_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_delete_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_trade_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_cross_trade_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_broken_trade_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_message_header_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_sequenced_data_packet_v20a(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_sequenced_message_header_v20a(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_add_order_v20a(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_stock_halt_status(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_message_header_v20a(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_sequenced_data_packet_v20(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_add_order_v20(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_sequenced_data_packet_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_sequenced_message_header_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_add_order_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_executed_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_order_cancel_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_trade_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_client_packet_client_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t client_packet_type);
static unsigned dissect_nsmequities_totalview_client_packet_client_payload_v502023(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t client_packet_type);
static unsigned dissect_nsmequities_totalview_client_payload_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t client_packet_type);
static unsigned dissect_nsmequities_totalview_client_payload_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t client_packet_type);
static unsigned dissect_nsmequities_totalview_server_packet_server_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type);
static unsigned dissect_nsmequities_totalview_server_packet_server_payload_v502026(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type);
static unsigned dissect_nsmequities_totalview_server_packet_server_payload_v502023(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type);
static unsigned dissect_nsmequities_totalview_server_packet_server_payload_v502022(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type);
static unsigned dissect_nsmequities_totalview_server_packet_server_payload_v502018(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type);
static unsigned dissect_nsmequities_totalview_server_packet_server_payload_v502017(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type);
static unsigned dissect_nsmequities_totalview_server_packet_server_payload_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type);
static unsigned dissect_nsmequities_totalview_server_payload_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type);
static unsigned dissect_nsmequities_totalview_server_packet_server_payload_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type);
static unsigned dissect_nsmequities_totalview_server_payload_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type);
static unsigned dissect_nsmequities_totalview_server_payload_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type);
static unsigned dissect_nsmequities_totalview_server_packet_server_payload_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type);
static unsigned dissect_nsmequities_totalview_server_payload_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type);
static unsigned dissect_nsmequities_totalview_server_payload_v20a(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type);
static unsigned dissect_nsmequities_totalview_server_payload_v20(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type);
static unsigned dissect_nsmequities_totalview_server_payload_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type);
static unsigned dissect_nsmequities_totalview_sequenced_message(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t sequenced_message_type);
static unsigned dissect_nsmequities_totalview_sequenced_message_v502026(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t sequenced_message_type);
static unsigned dissect_nsmequities_totalview_sequenced_message_v502023(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t sequenced_message_type);
static unsigned dissect_nsmequities_totalview_sequenced_message_v502022(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t sequenced_message_type);
static unsigned dissect_nsmequities_totalview_sequenced_message_v502018(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t sequenced_message_type);
static unsigned dissect_nsmequities_totalview_sequenced_message_v502017(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t sequenced_message_type);
static unsigned dissect_nsmequities_totalview_sequenced_message_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t sequenced_message_type);
static unsigned dissect_nsmequities_totalview_sequenced_message_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
static unsigned dissect_nsmequities_totalview_sequenced_message_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t sequenced_message_type);
static unsigned dissect_nsmequities_totalview_sequenced_message_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
static unsigned dissect_nsmequities_totalview_sequenced_message_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
static unsigned dissect_nsmequities_totalview_sequenced_message_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t sequenced_message_type);
static unsigned dissect_nsmequities_totalview_sequenced_message_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
static unsigned dissect_nsmequities_totalview_sequenced_message_v20a(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
static unsigned dissect_nsmequities_totalview_sequenced_message_v20(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
static unsigned dissect_nsmequities_totalview_sequenced_message_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
static unsigned dissect_nsmequities_totalview_packet_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
static unsigned dissect_nsmequities_totalview_packet_payload_v502026(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
static unsigned dissect_nsmequities_totalview_packet_payload_v502023(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
static unsigned dissect_nsmequities_totalview_packet_payload_v502022(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
static unsigned dissect_nsmequities_totalview_packet_payload_v502018(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
static unsigned dissect_nsmequities_totalview_packet_payload_v502017(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
static unsigned dissect_nsmequities_totalview_packet_payload_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
static unsigned dissect_nsmequities_totalview_packet_payload_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
static unsigned dissect_nsmequities_totalview_packet_payload_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
static unsigned dissect_nsmequities_totalview_packet_payload_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
static unsigned dissect_nsmequities_totalview_packet_payload_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
static unsigned dissect_nsmequities_totalview_packet_payload_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
static unsigned dissect_nsmequities_totalview_payload_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
static unsigned dissect_nsmequities_totalview_payload_v20a(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
static unsigned dissect_nsmequities_totalview_payload_v20(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);

/* Client Packet Header */
static unsigned
dissect_nsmequities_totalview_client_packet_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (nsmequities_totalview_show_headers) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_nsmequities_totalview_client_packet_header, &item, "Client Packet Header");
    }

    unsigned start = offset;

    offset = parse_nsmequities_totalview_packet_length(tvb, pinfo, group, offset);
    offset = parse_nsmequities_totalview_client_packet_type(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Debug Packet */
static unsigned
dissect_nsmequities_totalview_debug_packet(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;

    /* Debug Text: spans Packet Length */
    uint32_t debug_text = tvb_get_ntohs(tvb, start - 3) - 1;

    if (debug_text > 0) {
        offset = parse_nsmequities_totalview_debug_text(tvb, pinfo, tree, offset, debug_text);
    }

    return offset;
}

/* Login Request Packet */
static unsigned
dissect_nsmequities_totalview_login_request_packet(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_username(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_password(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_requested_session(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_requested_sequence_number(tvb, pinfo, tree, offset);

    return offset;
}

/* Unsequenced Data Packet */
static unsigned
dissect_nsmequities_totalview_unsequenced_data_packet(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;

    offset = parse_nsmequities_totalview_unsequenced_message_type(tvb, pinfo, tree, offset);

    /* Unsequenced Message: spans Packet Length */
    uint32_t unsequenced_message = tvb_get_ntohs(tvb, start - 3) - 2;

    if (unsequenced_message > 0) {
        offset = parse_nsmequities_totalview_unsequenced_message(tvb, pinfo, tree, offset, unsequenced_message);
    }

    return offset;
}

/* Server Packet Header */
static unsigned
dissect_nsmequities_totalview_server_packet_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (nsmequities_totalview_show_headers) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_nsmequities_totalview_server_packet_header, &item, "Server Packet Header");
    }

    unsigned start = offset;

    offset = parse_nsmequities_totalview_packet_length(tvb, pinfo, group, offset);
    offset = parse_nsmequities_totalview_server_packet_type(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Login Accepted Packet */
static unsigned
dissect_nsmequities_totalview_login_accepted_packet(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_accepted_session(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_accepted_sequence_number(tvb, pinfo, tree, offset);

    return offset;
}

/* Login Rejected Packet */
static unsigned
dissect_nsmequities_totalview_login_rejected_packet(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_reject_reason_code(tvb, pinfo, tree, offset);

    return offset;
}

/* Sequenced Data Packet */
static unsigned
dissect_nsmequities_totalview_sequenced_data_packet(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;

    /* Implicit Sequenced Data Packet Sequence Number */
    uint64_t sequence;

    if (nsmequities_totalview_sequence_next(pinfo, &sequence)) {
        proto_item_set_generated(proto_tree_add_uint64(tree, hf_nsmequities_totalview_sequenced_data_packet_sequence_number, tvb, offset, 0, sequence));
    }

    offset = parse_nsmequities_totalview_market_session_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_sequenced_message_type(tvb, pinfo, tree, offset);

    uint32_t sequenced_message_type = tvb_get_uint8(tvb, start + 1);

    offset = dissect_nsmequities_totalview_sequenced_message(tvb, pinfo, tree, offset, sequenced_message_type);

    return offset;
}

/* System Event Message */
static unsigned
dissect_nsmequities_totalview_system_event(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_event_code(tvb, pinfo, tree, offset);

    return offset;
}

/* Stock Directory Message */
static unsigned
dissect_nsmequities_totalview_stock_directory(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_category(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_financial_status_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lot_size(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lots_only(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_issue_classification(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_issue_sub_type(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_authenticity(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_short_sale_threshold_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_ipo_flag(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_luld_reference_price_tier(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_etp_flag(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_etp_leverage_factor(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_inverse_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_elo_flag(tvb, pinfo, tree, offset);

    return offset;
}

/* Stock Trading Action Message */
static unsigned
dissect_nsmequities_totalview_stock_trading_action(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_trading_state(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_reserved(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_reason_code(tvb, pinfo, tree, offset);

    return offset;
}

/* Reg Sho Short Sale Price Test Restricted Indicator Message */
static unsigned
dissect_nsmequities_totalview_reg_sho_short_sale_price_test_restricted_indicator(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_locate_code(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_reg_sho_action(tvb, pinfo, tree, offset);

    return offset;
}

/* Market Participant Position Message */
static unsigned
dissect_nsmequities_totalview_market_participant_position(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_mpid(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_primary_market_maker(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_maker_mode(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_participant_state(tvb, pinfo, tree, offset);

    return offset;
}

/* Mwcb Decline Level Message */
static unsigned
dissect_nsmequities_totalview_mwcb_decline_level(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_level_1(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_level_2(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_level_3(tvb, pinfo, tree, offset);

    return offset;
}

/* Mwcb Status Level Message */
static unsigned
dissect_nsmequities_totalview_mwcb_status_level(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_breached_level(tvb, pinfo, tree, offset);

    return offset;
}

/* Ipo Quoting Period Update */
static unsigned
dissect_nsmequities_totalview_ipo_quoting_period_update(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_ipo_quotation_release_time(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_ipo_quotation_release_qualifier(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_ipo_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Luld Auction Collar Message */
static unsigned
dissect_nsmequities_totalview_luld_auction_collar(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_auction_collar_reference_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_upper_auction_collar_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_lower_auction_collar_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_auction_collar_extension(tvb, pinfo, tree, offset);

    return offset;
}

/* Operational Halt Message */
static unsigned
dissect_nsmequities_totalview_operational_halt(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_code(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_operational_halt_action(tvb, pinfo, tree, offset);

    return offset;
}

/* Add Order No Mpid Attribution Message */
static unsigned
dissect_nsmequities_totalview_add_order_no_mpid_attribution(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_buy_sell_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Add Order With Mpid Attribution Message */
static unsigned
dissect_nsmequities_totalview_add_order_with_mpid_attribution(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_buy_sell_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_attribution(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_elo_flag(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Executed Message */
static unsigned
dissect_nsmequities_totalview_order_executed(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_executed_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Executed With Price Message */
static unsigned
dissect_nsmequities_totalview_order_executed_with_price(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_executed_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_printable(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_execution_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Cancel Message */
static unsigned
dissect_nsmequities_totalview_order_cancel(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cancelled_shares(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Delete Message */
static unsigned
dissect_nsmequities_totalview_order_delete(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Replace Message */
static unsigned
dissect_nsmequities_totalview_order_replace(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_original_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_new_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_elo_flag(tvb, pinfo, tree, offset);

    return offset;
}

/* Non Cross Trade Message */
static unsigned
dissect_nsmequities_totalview_non_cross_trade(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_buy_sell_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number(tvb, pinfo, tree, offset);

    return offset;
}

/* Cross Trade Message */
static unsigned
dissect_nsmequities_totalview_cross_trade(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_type(tvb, pinfo, tree, offset);

    return offset;
}

/* Broken Trade Message */
static unsigned
dissect_nsmequities_totalview_broken_trade(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number(tvb, pinfo, tree, offset);

    return offset;
}

/* Net Order Imbalance Indicator Message */
static unsigned
dissect_nsmequities_totalview_net_order_imbalance_indicator(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_paired_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_imbalance_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_imbalance_direction(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_far_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_near_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_current_reference_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_type(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_variation_indicator(tvb, pinfo, tree, offset);

    return offset;
}

/* Retail Price Improvement Indicator Message */
static unsigned
dissect_nsmequities_totalview_retail_price_improvement_indicator(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_interest_flag(tvb, pinfo, tree, offset);

    return offset;
}

/* Direct Listing With Capital Raise Price Discovery Message */
static unsigned
dissect_nsmequities_totalview_direct_listing_with_capital_raise_price_discovery(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_open_eligibility_status(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_minimum_allowable_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_maximum_allowable_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_near_execution_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_near_execution_time(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_lower_price_range_collar(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_upper_price_range_collar(tvb, pinfo, tree, offset);

    return offset;
}

/* Message Header */
static unsigned
dissect_nsmequities_totalview_message_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (nsmequities_totalview_show_headers) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_nsmequities_totalview_message_header, &item, "Message Header");
    }

    unsigned start = offset;

    offset = parse_nsmequities_totalview_message_length(tvb, pinfo, group, offset);
    offset = parse_nsmequities_totalview_market_session_indicator(tvb, pinfo, group, offset);
    offset = parse_nsmequities_totalview_message_type(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Sequenced Data Packet */
static unsigned
dissect_nsmequities_totalview_sequenced_data_packet_v502026(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;

    /* Implicit Sequenced Data Packet Sequence Number */
    uint64_t sequence;

    if (nsmequities_totalview_sequence_next(pinfo, &sequence)) {
        proto_item_set_generated(proto_tree_add_uint64(tree, hf_nsmequities_totalview_sequenced_data_packet_sequence_number, tvb, offset, 0, sequence));
    }

    offset = parse_nsmequities_totalview_sequenced_message_type(tvb, pinfo, tree, offset);

    uint32_t sequenced_message_type = tvb_get_uint8(tvb, start);

    offset = dissect_nsmequities_totalview_sequenced_message_v502026(tvb, pinfo, tree, offset, sequenced_message_type);

    return offset;
}

/* Stock Directory Message V502026 */
static unsigned
dissect_nsmequities_totalview_stock_directory_v502026(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_category(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_financial_status_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lot_size(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lots_only(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_issue_classification(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_issue_sub_type(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_authenticity(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_short_sale_threshold_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_ipo_flag(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_luld_reference_price_tier(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_etp_flag(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_etp_leverage_factor(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_inverse_indicator(tvb, pinfo, tree, offset);

    return offset;
}

/* Luld Auction Collar Message V502026 */
static unsigned
dissect_nsmequities_totalview_luld_auction_collar_v502026(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_auction_collar_reference_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_upper_auction_collar_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_lower_auction_collar_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_auction_collar_extension_v502026(tvb, pinfo, tree, offset);

    return offset;
}

/* Add Order With Mpid Attribution Message V502026 */
static unsigned
dissect_nsmequities_totalview_add_order_with_mpid_attribution_v502026(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_buy_sell_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_attribution(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Replace Message V502026 */
static unsigned
dissect_nsmequities_totalview_order_replace_v502026(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_original_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_new_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Direct Listing With Capital Raise Price Discovery Message */
static unsigned
dissect_nsmequities_totalview_direct_listing_with_capital_raise_price_discovery_v502026(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_open_eligibility_status(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_minimum_allowable_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_maximum_allowable_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_near_execution_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_near_execution_time_v502026(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_lower_price_range_collar(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_upper_price_range_collar(tvb, pinfo, tree, offset);

    return offset;
}

/* Message Header */
static unsigned
dissect_nsmequities_totalview_message_header_v502026(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (nsmequities_totalview_show_headers) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_nsmequities_totalview_message_header_v502026, &item, "Message Header");
    }

    unsigned start = offset;

    offset = parse_nsmequities_totalview_message_length(tvb, pinfo, group, offset);
    offset = parse_nsmequities_totalview_message_type(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Login Accepted Packet */
static unsigned
dissect_nsmequities_totalview_login_accepted_packet_v502023(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_accepted_session(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_accepted_sequence_number_v502023(tvb, pinfo, tree, offset);

    return offset;
}

/* Sequenced Data Packet */
static unsigned
dissect_nsmequities_totalview_sequenced_data_packet_v502023(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;

    /* Implicit Sequenced Data Packet Sequence Number */
    uint64_t sequence;

    if (nsmequities_totalview_sequence_next(pinfo, &sequence)) {
        proto_item_set_generated(proto_tree_add_uint64(tree, hf_nsmequities_totalview_sequenced_data_packet_sequence_number, tvb, offset, 0, sequence));
    }

    offset = parse_nsmequities_totalview_sequenced_message_type(tvb, pinfo, tree, offset);

    uint32_t sequenced_message_type = tvb_get_uint8(tvb, start);

    offset = dissect_nsmequities_totalview_sequenced_message_v502023(tvb, pinfo, tree, offset, sequenced_message_type);

    return offset;
}

/* Stock Directory Message V502023 */
static unsigned
dissect_nsmequities_totalview_stock_directory_v502023(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_category(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_financial_status_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lot_size(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lots_only(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_issue_classification(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_issue_sub_type(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_authenticity(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_short_sale_threshold_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_ipo_flag(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_luld_reference_price_tier(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_etp_flag(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_etp_leverage_factor(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_inverse_indicator(tvb, pinfo, tree, offset);

    return offset;
}

/* Luld Auction Collar Message V502023 */
static unsigned
dissect_nsmequities_totalview_luld_auction_collar_v502023(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_auction_collar_reference_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_upper_auction_collar_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_lower_auction_collar_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_auction_collar_extension_v502026(tvb, pinfo, tree, offset);

    return offset;
}

/* Add Order With Mpid Attribution Message V502023 */
static unsigned
dissect_nsmequities_totalview_add_order_with_mpid_attribution_v502023(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_buy_sell_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_attribution(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Replace Message V502023 */
static unsigned
dissect_nsmequities_totalview_order_replace_v502023(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_original_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_new_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Sequenced Data Packet */
static unsigned
dissect_nsmequities_totalview_sequenced_data_packet_v502022(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;

    /* Implicit Sequenced Data Packet Sequence Number */
    uint64_t sequence;

    if (nsmequities_totalview_sequence_next(pinfo, &sequence)) {
        proto_item_set_generated(proto_tree_add_uint64(tree, hf_nsmequities_totalview_sequenced_data_packet_sequence_number, tvb, offset, 0, sequence));
    }

    offset = parse_nsmequities_totalview_sequenced_message_type(tvb, pinfo, tree, offset);

    uint32_t sequenced_message_type = tvb_get_uint8(tvb, start);

    offset = dissect_nsmequities_totalview_sequenced_message_v502022(tvb, pinfo, tree, offset, sequenced_message_type);

    return offset;
}

/* Stock Directory Message V502022 */
static unsigned
dissect_nsmequities_totalview_stock_directory_v502022(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_category(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_financial_status_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lot_size(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lots_only(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_issue_classification(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_issue_sub_type(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_authenticity(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_short_sale_threshold_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_ipo_flag(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_luld_reference_price_tier(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_etp_flag(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_etp_leverage_factor(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_inverse_indicator(tvb, pinfo, tree, offset);

    return offset;
}

/* Luld Auction Collar Message V502022 */
static unsigned
dissect_nsmequities_totalview_luld_auction_collar_v502022(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_auction_collar_reference_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_upper_auction_collar_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_lower_auction_collar_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_auction_collar_extension_v502026(tvb, pinfo, tree, offset);

    return offset;
}

/* Add Order With Mpid Attribution Message V502022 */
static unsigned
dissect_nsmequities_totalview_add_order_with_mpid_attribution_v502022(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_buy_sell_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_attribution(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Replace Message V502022 */
static unsigned
dissect_nsmequities_totalview_order_replace_v502022(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_original_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_new_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Sequenced Data Packet */
static unsigned
dissect_nsmequities_totalview_sequenced_data_packet_v502018(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;

    /* Implicit Sequenced Data Packet Sequence Number */
    uint64_t sequence;

    if (nsmequities_totalview_sequence_next(pinfo, &sequence)) {
        proto_item_set_generated(proto_tree_add_uint64(tree, hf_nsmequities_totalview_sequenced_data_packet_sequence_number, tvb, offset, 0, sequence));
    }

    offset = parse_nsmequities_totalview_sequenced_message_type(tvb, pinfo, tree, offset);

    uint32_t sequenced_message_type = tvb_get_uint8(tvb, start);

    offset = dissect_nsmequities_totalview_sequenced_message_v502018(tvb, pinfo, tree, offset, sequenced_message_type);

    return offset;
}

/* Stock Directory Message V502018 */
static unsigned
dissect_nsmequities_totalview_stock_directory_v502018(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_category(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_financial_status_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lot_size(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lots_only(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_issue_classification(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_issue_sub_type(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_authenticity(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_short_sale_threshold_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_ipo_flag(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_luld_reference_price_tier(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_etp_flag(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_etp_leverage_factor(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_inverse_indicator(tvb, pinfo, tree, offset);

    return offset;
}

/* Luld Auction Collar Message V502018 */
static unsigned
dissect_nsmequities_totalview_luld_auction_collar_v502018(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_auction_collar_reference_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_upper_auction_collar_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_lower_auction_collar_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_auction_collar_extension_v502026(tvb, pinfo, tree, offset);

    return offset;
}

/* Add Order With Mpid Attribution Message V502018 */
static unsigned
dissect_nsmequities_totalview_add_order_with_mpid_attribution_v502018(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_buy_sell_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_attribution(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Replace Message V502018 */
static unsigned
dissect_nsmequities_totalview_order_replace_v502018(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_original_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_new_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Sequenced Data Packet */
static unsigned
dissect_nsmequities_totalview_sequenced_data_packet_v502017(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;

    /* Implicit Sequenced Data Packet Sequence Number */
    uint64_t sequence;

    if (nsmequities_totalview_sequence_next(pinfo, &sequence)) {
        proto_item_set_generated(proto_tree_add_uint64(tree, hf_nsmequities_totalview_sequenced_data_packet_sequence_number, tvb, offset, 0, sequence));
    }

    offset = parse_nsmequities_totalview_sequenced_message_type(tvb, pinfo, tree, offset);

    uint32_t sequenced_message_type = tvb_get_uint8(tvb, start);

    offset = dissect_nsmequities_totalview_sequenced_message_v502017(tvb, pinfo, tree, offset, sequenced_message_type);

    return offset;
}

/* Stock Directory Message V502017 */
static unsigned
dissect_nsmequities_totalview_stock_directory_v502017(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_category(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_financial_status_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lot_size(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lots_only(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_issue_classification(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_issue_sub_type(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_authenticity(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_short_sale_threshold_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_ipo_flag(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_luld_reference_price_tier(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_etp_flag(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_etp_leverage_factor(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_inverse_indicator(tvb, pinfo, tree, offset);

    return offset;
}

/* Luld Auction Collar Message V502017 */
static unsigned
dissect_nsmequities_totalview_luld_auction_collar_v502017(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_auction_collar_reference_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_upper_auction_collar_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_lower_auction_collar_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_auction_collar_extension_v502026(tvb, pinfo, tree, offset);

    return offset;
}

/* Add Order With Mpid Attribution Message V502017 */
static unsigned
dissect_nsmequities_totalview_add_order_with_mpid_attribution_v502017(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_buy_sell_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_attribution(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Replace Message V502017 */
static unsigned
dissect_nsmequities_totalview_order_replace_v502017(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_original_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_new_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Retail Interest Message */
static unsigned
dissect_nsmequities_totalview_retail_interest(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_locate(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_tracking_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_interest_flag(tvb, pinfo, tree, offset);

    return offset;
}

/* Sequenced Data Packet */
static unsigned
dissect_nsmequities_totalview_sequenced_data_packet_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;

    /* Implicit Sequenced Data Packet Sequence Number */
    uint64_t sequence;

    if (nsmequities_totalview_sequence_next(pinfo, &sequence)) {
        proto_item_set_generated(proto_tree_add_uint64(tree, hf_nsmequities_totalview_sequenced_data_packet_sequence_number, tvb, offset, 0, sequence));
    }

    offset = parse_nsmequities_totalview_sequenced_message_type(tvb, pinfo, tree, offset);

    uint32_t sequenced_message_type = tvb_get_uint8(tvb, start);

    offset = dissect_nsmequities_totalview_sequenced_message_v41(tvb, pinfo, tree, offset, sequenced_message_type);

    return offset;
}

/* Timestamp Message */
static unsigned
dissect_nsmequities_totalview_timestamp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_second(tvb, pinfo, tree, offset);

    return offset;
}

/* System Event Message V41 */
static unsigned
dissect_nsmequities_totalview_system_event_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_event_code(tvb, pinfo, tree, offset);

    return offset;
}

/* Stock Directory Message V41 */
static unsigned
dissect_nsmequities_totalview_stock_directory_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_category(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_financial_status_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lot_size(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lots_only(tvb, pinfo, tree, offset);

    return offset;
}

/* Stock Trading Action Message V41 */
static unsigned
dissect_nsmequities_totalview_stock_trading_action_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_trading_state(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_reserved(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_reason(tvb, pinfo, tree, offset);

    return offset;
}

/* Reg Sho Short Sale Price Test Restricted Indicator Message V41 */
static unsigned
dissect_nsmequities_totalview_reg_sho_short_sale_price_test_restricted_indicator_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_reg_sho_action(tvb, pinfo, tree, offset);

    return offset;
}

/* Market Participant Position Message V41 */
static unsigned
dissect_nsmequities_totalview_market_participant_position_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_mpid(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_primary_market_maker(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_maker_mode(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_participant_state(tvb, pinfo, tree, offset);

    return offset;
}

/* Add Order Message */
static unsigned
dissect_nsmequities_totalview_add_order(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_side(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Add Order With Mpid Message */
static unsigned
dissect_nsmequities_totalview_add_order_with_mpid(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_side(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_attribution(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Executed Message V41 */
static unsigned
dissect_nsmequities_totalview_order_executed_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_executed_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Executed With Price Message V41 */
static unsigned
dissect_nsmequities_totalview_order_executed_with_price_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_executed_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_printable(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_execution_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Cancel Message V41 */
static unsigned
dissect_nsmequities_totalview_order_cancel_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_canceled_shares(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Delete Message V41 */
static unsigned
dissect_nsmequities_totalview_order_delete_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Replace Message V41 */
static unsigned
dissect_nsmequities_totalview_order_replace_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_original_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_new_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Message */
static unsigned
dissect_nsmequities_totalview_trade(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_side(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number(tvb, pinfo, tree, offset);

    return offset;
}

/* Cross Trade Message V41 */
static unsigned
dissect_nsmequities_totalview_cross_trade_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_type(tvb, pinfo, tree, offset);

    return offset;
}

/* Broken Trade Message V41 */
static unsigned
dissect_nsmequities_totalview_broken_trade_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number(tvb, pinfo, tree, offset);

    return offset;
}

/* Net Order Imbalance Indicator Message V41 */
static unsigned
dissect_nsmequities_totalview_net_order_imbalance_indicator_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_paired_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_imbalance_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_imbalance_direction(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_far_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_near_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_current_reference_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_type(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_variation_indicator(tvb, pinfo, tree, offset);

    return offset;
}

/* Retail Price Improvement Indicator Message V41 */
static unsigned
dissect_nsmequities_totalview_retail_price_improvement_indicator_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_interest_flag(tvb, pinfo, tree, offset);

    return offset;
}

/* Client Packet Header */
static unsigned
dissect_nsmequities_totalview_client_packet_header_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (nsmequities_totalview_show_headers) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_nsmequities_totalview_client_packet_header_v32, &item, "Client Packet Header");
    }

    unsigned start = offset;

    offset = parse_nsmequities_totalview_client_packet_type(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Debug Packet */
static unsigned
dissect_nsmequities_totalview_debug_packet_v32(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    /* Text: spans what is left of the message */
    uint32_t text = tvb_reported_length_remaining(tvb, offset) - 1;

    if (text > 0) {
        offset = parse_nsmequities_totalview_text(tvb, pinfo, tree, offset, text);
    }

    return offset;
}

/* Login Request Packet */
static unsigned
dissect_nsmequities_totalview_login_request_packet_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_username_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_password_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_requested_session_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_requested_sequence_number_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Unsequenced Data Packet */
static unsigned
dissect_nsmequities_totalview_unsequenced_data_packet_v32(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, unsigned offset)
{
    /* Unsequenced Message: spans what is left of the message */
    uint32_t unsequenced_message = tvb_reported_length_remaining(tvb, offset) - 1;

    if (unsequenced_message > 0) {
        offset = parse_nsmequities_totalview_unsequenced_message_v32(tvb, pinfo, tree, offset, unsequenced_message);
    }

    return offset;
}

/* Server Packet Header */
static unsigned
dissect_nsmequities_totalview_server_packet_header_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (nsmequities_totalview_show_headers) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_nsmequities_totalview_server_packet_header_v32, &item, "Server Packet Header");
    }

    unsigned start = offset;

    offset = parse_nsmequities_totalview_server_packet_type(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Login Accepted Packet */
static unsigned
dissect_nsmequities_totalview_login_accepted_packet_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_accepted_session_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_accepted_sequence_number_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Sequenced Data Packet */
static unsigned
dissect_nsmequities_totalview_sequenced_data_packet_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;

    offset = dissect_nsmequities_totalview_sequenced_message_header(tvb, pinfo, tree, offset);

    uint32_t message_type = tvb_get_uint8(tvb, start);

    offset = dissect_nsmequities_totalview_sequenced_message_v32(tvb, pinfo, tree, offset, message_type);

    return offset;
}

/* Sequenced Message Header */
static unsigned
dissect_nsmequities_totalview_sequenced_message_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (nsmequities_totalview_show_headers) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_nsmequities_totalview_sequenced_message_header, &item, "Sequenced Message Header");
    }

    unsigned start = offset;

    offset = parse_nsmequities_totalview_message_type(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Seconds Message */
static unsigned
dissect_nsmequities_totalview_seconds(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_second_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Milliseconds Message */
static unsigned
dissect_nsmequities_totalview_milliseconds(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_millisecond(tvb, pinfo, tree, offset);

    return offset;
}

/* System Event Message */
static unsigned
dissect_nsmequities_totalview_system_event_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_event_code(tvb, pinfo, tree, offset);

    return offset;
}

/* Stock Directory Message */
static unsigned
dissect_nsmequities_totalview_stock_directory_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_category(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_financial_status_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lot_size_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lots_only(tvb, pinfo, tree, offset);

    return offset;
}

/* Stock Trading Action Message */
static unsigned
dissect_nsmequities_totalview_stock_trading_action_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_trading_state(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_reserved_1(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_reason(tvb, pinfo, tree, offset);

    return offset;
}

/* Reg Sho Short Sale Price Test Restricted Indicator Message */
static unsigned
dissect_nsmequities_totalview_reg_sho_short_sale_price_test_restricted_indicator_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_reg_sho_action(tvb, pinfo, tree, offset);

    return offset;
}

/* Market Participant Position Message */
static unsigned
dissect_nsmequities_totalview_market_participant_position_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_mpid(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_primary_market_maker(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_maker_mode(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_participant_state(tvb, pinfo, tree, offset);

    return offset;
}

/* Add Order Message */
static unsigned
dissect_nsmequities_totalview_add_order_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_side(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Add Order With Mpid Message */
static unsigned
dissect_nsmequities_totalview_add_order_with_mpid_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_side(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_attribution(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Executed Message */
static unsigned
dissect_nsmequities_totalview_order_executed_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_executed_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Executed With Price Message */
static unsigned
dissect_nsmequities_totalview_order_executed_with_price_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_executed_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_printable(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_execution_price_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Cancel Message */
static unsigned
dissect_nsmequities_totalview_order_cancel_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_canceled_shares_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Delete Message */
static unsigned
dissect_nsmequities_totalview_order_delete_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Replace Message */
static unsigned
dissect_nsmequities_totalview_order_replace_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_original_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_new_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Message */
static unsigned
dissect_nsmequities_totalview_trade_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_side(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Cross Trade Message */
static unsigned
dissect_nsmequities_totalview_cross_trade_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_cross_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_type(tvb, pinfo, tree, offset);

    return offset;
}

/* Broken Trade Message */
static unsigned
dissect_nsmequities_totalview_broken_trade_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_match_number_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Net Order Imbalance Indicator Message */
static unsigned
dissect_nsmequities_totalview_net_order_imbalance_indicator_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_paired_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_imbalance_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_imbalance_direction(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_far_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_near_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_current_reference_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_type(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_variation_indicator(tvb, pinfo, tree, offset);

    return offset;
}

/* Retail Price Improvement Indicator Message */
static unsigned
dissect_nsmequities_totalview_retail_price_improvement_indicator_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_interest_flag(tvb, pinfo, tree, offset);

    return offset;
}

/* System Event Message V32 */
static unsigned
dissect_nsmequities_totalview_system_event_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_event_code(tvb, pinfo, tree, offset);

    return offset;
}

/* Stock Directory Message V32 */
static unsigned
dissect_nsmequities_totalview_stock_directory_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_category(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_financial_status_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lot_size_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lots_only(tvb, pinfo, tree, offset);

    return offset;
}

/* Stock Trading Action Message V32 */
static unsigned
dissect_nsmequities_totalview_stock_trading_action_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_trading_state(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_reserved_1(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_reason(tvb, pinfo, tree, offset);

    return offset;
}

/* Reg Sho Short Sale Price Test Restricted Indicator Message V32 */
static unsigned
dissect_nsmequities_totalview_reg_sho_short_sale_price_test_restricted_indicator_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_reg_sho_action(tvb, pinfo, tree, offset);

    return offset;
}

/* Market Participant Position Message V32 */
static unsigned
dissect_nsmequities_totalview_market_participant_position_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_mpid(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_primary_market_maker(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_maker_mode(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_participant_state(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Executed Message V32 */
static unsigned
dissect_nsmequities_totalview_order_executed_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_executed_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Executed With Price Message V32 */
static unsigned
dissect_nsmequities_totalview_order_executed_with_price_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_executed_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_printable(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_execution_price_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Cancel Message V32 */
static unsigned
dissect_nsmequities_totalview_order_cancel_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_canceled_shares_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Delete Message V32 */
static unsigned
dissect_nsmequities_totalview_order_delete_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Replace Message V32 */
static unsigned
dissect_nsmequities_totalview_order_replace_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_original_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_new_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Cross Trade Message V32 */
static unsigned
dissect_nsmequities_totalview_cross_trade_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_cross_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_type(tvb, pinfo, tree, offset);

    return offset;
}

/* Broken Trade Message V32 */
static unsigned
dissect_nsmequities_totalview_broken_trade_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_match_number_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Net Order Imbalance Indicator Message V32 */
static unsigned
dissect_nsmequities_totalview_net_order_imbalance_indicator_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_paired_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_imbalance_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_imbalance_direction(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_far_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_near_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_current_reference_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_type(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_variation_indicator(tvb, pinfo, tree, offset);

    return offset;
}

/* Retail Price Improvement Indicator Message V32 */
static unsigned
dissect_nsmequities_totalview_retail_price_improvement_indicator_v32_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_interest_flag(tvb, pinfo, tree, offset);

    return offset;
}

/* Sequenced Data Packet */
static unsigned
dissect_nsmequities_totalview_sequenced_data_packet_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;

    /* Implicit Sequenced Data Packet Sequence Number */
    uint64_t sequence;

    if (nsmequities_totalview_sequence_next(pinfo, &sequence)) {
        proto_item_set_generated(proto_tree_add_uint64(tree, hf_nsmequities_totalview_sequenced_data_packet_sequence_number, tvb, offset, 0, sequence));
    }

    offset = parse_nsmequities_totalview_sequenced_message_type(tvb, pinfo, tree, offset);

    uint32_t sequenced_message_type = tvb_get_uint8(tvb, start);

    offset = dissect_nsmequities_totalview_sequenced_message_v40(tvb, pinfo, tree, offset, sequenced_message_type);

    return offset;
}

/* System Event Message V40 */
static unsigned
dissect_nsmequities_totalview_system_event_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_event_code(tvb, pinfo, tree, offset);

    return offset;
}

/* Stock Directory Message V40 */
static unsigned
dissect_nsmequities_totalview_stock_directory_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_category(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_financial_status_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lot_size(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lots_only(tvb, pinfo, tree, offset);

    return offset;
}

/* Stock Trading Action Message V40 */
static unsigned
dissect_nsmequities_totalview_stock_trading_action_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_trading_state(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_reserved(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_reason(tvb, pinfo, tree, offset);

    return offset;
}

/* Market Participant Position Message V40 */
static unsigned
dissect_nsmequities_totalview_market_participant_position_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_mpid(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_primary_market_maker(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_maker_mode(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_participant_state(tvb, pinfo, tree, offset);

    return offset;
}

/* Add Order Message */
static unsigned
dissect_nsmequities_totalview_add_order_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_side(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Add Order With Mpid Message */
static unsigned
dissect_nsmequities_totalview_add_order_with_mpid_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_side(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_attribution(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Executed Message V40 */
static unsigned
dissect_nsmequities_totalview_order_executed_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_executed_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Executed With Price Message V40 */
static unsigned
dissect_nsmequities_totalview_order_executed_with_price_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_executed_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_printable(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_execution_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Cancel Message V40 */
static unsigned
dissect_nsmequities_totalview_order_cancel_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_canceled_shares(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Delete Message V40 */
static unsigned
dissect_nsmequities_totalview_order_delete_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Replace Message V40 */
static unsigned
dissect_nsmequities_totalview_order_replace_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_original_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_new_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Message */
static unsigned
dissect_nsmequities_totalview_trade_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_side(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number(tvb, pinfo, tree, offset);

    return offset;
}

/* Cross Trade Message V40 */
static unsigned
dissect_nsmequities_totalview_cross_trade_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_type(tvb, pinfo, tree, offset);

    return offset;
}

/* Broken Trade Message V40 */
static unsigned
dissect_nsmequities_totalview_broken_trade_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number(tvb, pinfo, tree, offset);

    return offset;
}

/* Net Order Imbalance Indicator Message V40 */
static unsigned
dissect_nsmequities_totalview_net_order_imbalance_indicator_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_paired_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_imbalance_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_imbalance_direction(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_far_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_near_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_current_reference_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_type(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_variation_indicator(tvb, pinfo, tree, offset);

    return offset;
}

/* Sequenced Data Packet */
static unsigned
dissect_nsmequities_totalview_sequenced_data_packet_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;

    offset = dissect_nsmequities_totalview_sequenced_message_header(tvb, pinfo, tree, offset);

    uint32_t message_type = tvb_get_uint8(tvb, start);

    offset = dissect_nsmequities_totalview_sequenced_message_v31(tvb, pinfo, tree, offset, message_type);

    return offset;
}

/* Stock Directory Message */
static unsigned
dissect_nsmequities_totalview_stock_directory_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_category(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_financial_status_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lot_size_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lots_only(tvb, pinfo, tree, offset);

    return offset;
}

/* Stock Trading Action Message */
static unsigned
dissect_nsmequities_totalview_stock_trading_action_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_trading_state(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_reserved_1(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_reason(tvb, pinfo, tree, offset);

    return offset;
}

/* Market Participant Position Message */
static unsigned
dissect_nsmequities_totalview_market_participant_position_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_mpid(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_primary_market_maker(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_maker_mode(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_participant_state(tvb, pinfo, tree, offset);

    return offset;
}

/* Add Order Message */
static unsigned
dissect_nsmequities_totalview_add_order_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_side(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Add Order With Mpid Message */
static unsigned
dissect_nsmequities_totalview_add_order_with_mpid_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_side(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_attribution(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Message */
static unsigned
dissect_nsmequities_totalview_trade_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_side(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Cross Trade Message */
static unsigned
dissect_nsmequities_totalview_cross_trade_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_cross_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_type(tvb, pinfo, tree, offset);

    return offset;
}

/* Net Order Imbalance Indicator Message */
static unsigned
dissect_nsmequities_totalview_net_order_imbalance_indicator_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_paired_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_imbalance_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_imbalance_direction(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_far_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_near_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_current_reference_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_type(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_variation_indicator(tvb, pinfo, tree, offset);

    return offset;
}

/* System Event Message V31 */
static unsigned
dissect_nsmequities_totalview_system_event_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_event_code(tvb, pinfo, tree, offset);

    return offset;
}

/* Stock Directory Message V31 */
static unsigned
dissect_nsmequities_totalview_stock_directory_v31_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_category(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_financial_status_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lot_size_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lots_only(tvb, pinfo, tree, offset);

    return offset;
}

/* Stock Trading Action Message V31 */
static unsigned
dissect_nsmequities_totalview_stock_trading_action_v31_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_trading_state(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_reserved_1(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_reason(tvb, pinfo, tree, offset);

    return offset;
}

/* Market Participant Position Message V31 */
static unsigned
dissect_nsmequities_totalview_market_participant_position_v31_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_mpid(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_primary_market_maker(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_maker_mode(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_participant_state(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Executed Message V31 */
static unsigned
dissect_nsmequities_totalview_order_executed_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_executed_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Executed With Price Message V31 */
static unsigned
dissect_nsmequities_totalview_order_executed_with_price_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_executed_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_printable(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_execution_price_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Cancel Message V31 */
static unsigned
dissect_nsmequities_totalview_order_cancel_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_canceled_shares_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Delete Message V31 */
static unsigned
dissect_nsmequities_totalview_order_delete_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Replace Message V31 */
static unsigned
dissect_nsmequities_totalview_order_replace_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_original_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_new_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Cross Trade Message V31 */
static unsigned
dissect_nsmequities_totalview_cross_trade_v31_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_cross_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_type(tvb, pinfo, tree, offset);

    return offset;
}

/* Broken Trade Message V31 */
static unsigned
dissect_nsmequities_totalview_broken_trade_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_match_number_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Net Order Imbalance Indicator Message V31 */
static unsigned
dissect_nsmequities_totalview_net_order_imbalance_indicator_v31_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_paired_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_imbalance_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_imbalance_direction(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_far_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_near_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_current_reference_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_type(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_variation_indicator(tvb, pinfo, tree, offset);

    return offset;
}

/* Sequenced Data Packet */
static unsigned
dissect_nsmequities_totalview_sequenced_data_packet_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;

    offset = dissect_nsmequities_totalview_sequenced_message_header(tvb, pinfo, tree, offset);

    uint32_t message_type = tvb_get_uint8(tvb, start);

    offset = dissect_nsmequities_totalview_sequenced_message_v31f(tvb, pinfo, tree, offset, message_type);

    return offset;
}

/* Add Order Message */
static unsigned
dissect_nsmequities_totalview_add_order_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_side(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_display(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Replace Message */
static unsigned
dissect_nsmequities_totalview_order_replace_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_original_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_new_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_display(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Display Message */
static unsigned
dissect_nsmequities_totalview_order_display(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* System Event Message V31f */
static unsigned
dissect_nsmequities_totalview_system_event_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_event_code(tvb, pinfo, tree, offset);

    return offset;
}

/* Stock Directory Message V31f */
static unsigned
dissect_nsmequities_totalview_stock_directory_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_category(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_financial_status_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lot_size_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lots_only(tvb, pinfo, tree, offset);

    return offset;
}

/* Stock Trading Action Message V31f */
static unsigned
dissect_nsmequities_totalview_stock_trading_action_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_trading_state(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_reserved_1(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_reason(tvb, pinfo, tree, offset);

    return offset;
}

/* Market Participant Position Message V31f */
static unsigned
dissect_nsmequities_totalview_market_participant_position_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_mpid(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_primary_market_maker(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_maker_mode(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_participant_state(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Executed Message V31f */
static unsigned
dissect_nsmequities_totalview_order_executed_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_executed_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Executed With Price Message V31f */
static unsigned
dissect_nsmequities_totalview_order_executed_with_price_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_executed_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_printable(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_execution_price_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Cancel Message V31f */
static unsigned
dissect_nsmequities_totalview_order_cancel_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_canceled_shares_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Delete Message V31f */
static unsigned
dissect_nsmequities_totalview_order_delete_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Replace Message V31f */
static unsigned
dissect_nsmequities_totalview_order_replace_v31f_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_original_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_new_order_reference_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_display(tvb, pinfo, tree, offset);

    return offset;
}

/* Cross Trade Message V31f */
static unsigned
dissect_nsmequities_totalview_cross_trade_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_cross_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_type(tvb, pinfo, tree, offset);

    return offset;
}

/* Broken Trade Message V31f */
static unsigned
dissect_nsmequities_totalview_broken_trade_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_match_number_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Net Order Imbalance Indicator Message V31f */
static unsigned
dissect_nsmequities_totalview_net_order_imbalance_indicator_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_paired_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_imbalance_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_imbalance_direction(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_far_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_near_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_current_reference_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_type(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_variation_indicator(tvb, pinfo, tree, offset);

    return offset;
}

/* Sequenced Data Packet */
static unsigned
dissect_nsmequities_totalview_sequenced_data_packet_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;

    /* Implicit Sequenced Data Packet Sequence Number */
    uint64_t sequence;

    if (nsmequities_totalview_sequence_next(pinfo, &sequence)) {
        proto_item_set_generated(proto_tree_add_uint64(tree, hf_nsmequities_totalview_sequenced_data_packet_sequence_number, tvb, offset, 0, sequence));
    }

    offset = parse_nsmequities_totalview_sequenced_message_type(tvb, pinfo, tree, offset);

    uint32_t sequenced_message_type = tvb_get_uint8(tvb, start);

    offset = dissect_nsmequities_totalview_sequenced_message_v40f(tvb, pinfo, tree, offset, sequenced_message_type);

    return offset;
}

/* System Event Message V40f */
static unsigned
dissect_nsmequities_totalview_system_event_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_event_code(tvb, pinfo, tree, offset);

    return offset;
}

/* Stock Directory Message V40f */
static unsigned
dissect_nsmequities_totalview_stock_directory_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_category(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_financial_status_indicator(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lot_size(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_round_lots_only(tvb, pinfo, tree, offset);

    return offset;
}

/* Stock Trading Action Message V40f */
static unsigned
dissect_nsmequities_totalview_stock_trading_action_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_trading_state(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_reserved(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_reason(tvb, pinfo, tree, offset);

    return offset;
}

/* Market Participant Position Message V40f */
static unsigned
dissect_nsmequities_totalview_market_participant_position_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_mpid(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_primary_market_maker(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_maker_mode(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_market_participant_state(tvb, pinfo, tree, offset);

    return offset;
}

/* Add Order Message */
static unsigned
dissect_nsmequities_totalview_add_order_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_side(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_display(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Executed Message V40f */
static unsigned
dissect_nsmequities_totalview_order_executed_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_executed_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Executed With Price Message V40f */
static unsigned
dissect_nsmequities_totalview_order_executed_with_price_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_executed_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_printable(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_execution_price(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Cancel Message V40f */
static unsigned
dissect_nsmequities_totalview_order_cancel_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_canceled_shares(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Delete Message V40f */
static unsigned
dissect_nsmequities_totalview_order_delete_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Replace Message V40f */
static unsigned
dissect_nsmequities_totalview_order_replace_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_original_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_new_order_reference_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_display(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Display Message */
static unsigned
dissect_nsmequities_totalview_order_display_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_order_reference_number(tvb, pinfo, tree, offset);

    return offset;
}

/* Cross Trade Message V40f */
static unsigned
dissect_nsmequities_totalview_cross_trade_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_type(tvb, pinfo, tree, offset);

    return offset;
}

/* Broken Trade Message V40f */
static unsigned
dissect_nsmequities_totalview_broken_trade_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number(tvb, pinfo, tree, offset);

    return offset;
}

/* Net Order Imbalance Indicator Message V40f */
static unsigned
dissect_nsmequities_totalview_net_order_imbalance_indicator_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_nanoseconds(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_paired_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_imbalance_shares(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_imbalance_direction(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_far_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_near_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_current_reference_price(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_type(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_variation_indicator(tvb, pinfo, tree, offset);

    return offset;
}

/* Login Request Packet */
static unsigned
dissect_nsmequities_totalview_login_request_packet_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_username_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_password_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_requested_session_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_requested_sequence_number_v30(tvb, pinfo, tree, offset);

    return offset;
}

/* Login Accepted Packet */
static unsigned
dissect_nsmequities_totalview_login_accepted_packet_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_accepted_session_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_accepted_sequence_number_v30(tvb, pinfo, tree, offset);

    return offset;
}

/* Sequenced Data Packet */
static unsigned
dissect_nsmequities_totalview_sequenced_data_packet_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;

    offset = dissect_nsmequities_totalview_sequenced_message_header(tvb, pinfo, tree, offset);

    uint32_t message_type = tvb_get_uint8(tvb, start);

    offset = dissect_nsmequities_totalview_sequenced_message_v30(tvb, pinfo, tree, offset, message_type);

    return offset;
}

/* Add Order Message */
static unsigned
dissect_nsmequities_totalview_add_order_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v30(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_side(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Add Order With Mpid Message */
static unsigned
dissect_nsmequities_totalview_add_order_with_mpid_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v30(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_side(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_attribution(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Executed Message */
static unsigned
dissect_nsmequities_totalview_order_executed_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v30(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_executed_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number_v30(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Executed With Price Message */
static unsigned
dissect_nsmequities_totalview_order_executed_with_price_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v30(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_executed_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number_v30(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_printable(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_execution_price_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Cancel Message */
static unsigned
dissect_nsmequities_totalview_order_cancel_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v30(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_canceled_shares_v32(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Delete Message */
static unsigned
dissect_nsmequities_totalview_order_delete_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v30(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Message */
static unsigned
dissect_nsmequities_totalview_trade_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v30(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_side(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number_v30(tvb, pinfo, tree, offset);

    return offset;
}

/* Cross Trade Message */
static unsigned
dissect_nsmequities_totalview_cross_trade_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_cross_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number_v30(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_cross_type(tvb, pinfo, tree, offset);

    return offset;
}

/* Broken Trade Message */
static unsigned
dissect_nsmequities_totalview_broken_trade_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_match_number_v30(tvb, pinfo, tree, offset);

    return offset;
}

/* Message Header */
static unsigned
dissect_nsmequities_totalview_message_header_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (nsmequities_totalview_show_headers) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_nsmequities_totalview_message_header_v30, &item, "Message Header");
    }

    unsigned start = offset;

    offset = parse_nsmequities_totalview_message_type(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Sequenced Data Packet */
static unsigned
dissect_nsmequities_totalview_sequenced_data_packet_v20a(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;

    offset = dissect_nsmequities_totalview_sequenced_message_header_v20a(tvb, pinfo, tree, offset);

    uint32_t message_type = tvb_get_uint8(tvb, start + 8);

    offset = dissect_nsmequities_totalview_sequenced_message_v20a(tvb, pinfo, tree, offset, message_type);

    return offset;
}

/* Sequenced Message Header */
static unsigned
dissect_nsmequities_totalview_sequenced_message_header_v20a(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (nsmequities_totalview_show_headers) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_nsmequities_totalview_sequenced_message_header_v20a, &item, "Sequenced Message Header");
    }

    unsigned start = offset;

    offset = parse_nsmequities_totalview_timestamp_v20a(tvb, pinfo, group, offset);
    offset = parse_nsmequities_totalview_message_type(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Add Order Message */
static unsigned
dissect_nsmequities_totalview_add_order_v20a(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v30(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_side(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_display(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_mmid(tvb, pinfo, tree, offset);

    return offset;
}

/* Stock Halt Status Message */
static unsigned
dissect_nsmequities_totalview_stock_halt_status(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_halted(tvb, pinfo, tree, offset);

    return offset;
}

/* Message Header */
static unsigned
dissect_nsmequities_totalview_message_header_v20a(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (nsmequities_totalview_show_headers) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_nsmequities_totalview_message_header_v20a, &item, "Message Header");
    }

    unsigned start = offset;

    offset = parse_nsmequities_totalview_timestamp_v20a(tvb, pinfo, group, offset);
    offset = parse_nsmequities_totalview_message_type(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Sequenced Data Packet */
static unsigned
dissect_nsmequities_totalview_sequenced_data_packet_v20(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;

    offset = dissect_nsmequities_totalview_sequenced_message_header_v20a(tvb, pinfo, tree, offset);

    uint32_t message_type = tvb_get_uint8(tvb, start + 8);

    offset = dissect_nsmequities_totalview_sequenced_message_v20(tvb, pinfo, tree, offset, message_type);

    return offset;
}

/* Add Order Message */
static unsigned
dissect_nsmequities_totalview_add_order_v20(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v30(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_side(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_v32(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_display(tvb, pinfo, tree, offset);

    return offset;
}

/* Sequenced Data Packet */
static unsigned
dissect_nsmequities_totalview_sequenced_data_packet_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    unsigned start = offset;

    offset = dissect_nsmequities_totalview_sequenced_message_header_v10(tvb, pinfo, tree, offset);

    uint32_t message_type = tvb_get_uint8(tvb, start + 7);

    offset = dissect_nsmequities_totalview_sequenced_message_v10(tvb, pinfo, tree, offset, message_type);

    return offset;
}

/* Sequenced Message Header */
static unsigned
dissect_nsmequities_totalview_sequenced_message_header_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_item *item = NULL;
    proto_tree *group = tree;

    if (nsmequities_totalview_show_headers) {
        group = proto_tree_add_subtree(tree, tvb, offset, -1, ett_nsmequities_totalview_sequenced_message_header_v10, &item, "Sequenced Message Header");
    }

    unsigned start = offset;

    offset = parse_nsmequities_totalview_timestamp_v10(tvb, pinfo, group, offset);
    offset = parse_nsmequities_totalview_message_type(tvb, pinfo, group, offset);

    proto_item_set_len(item, offset - start);

    return offset;
}

/* Add Order Message */
static unsigned
dissect_nsmequities_totalview_add_order_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v30(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_side(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares_v10(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_v10(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_display(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Executed Message */
static unsigned
dissect_nsmequities_totalview_order_executed_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v30(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_executed_shares_v10(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number_v30(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_contra_broker_code(tvb, pinfo, tree, offset);

    return offset;
}

/* Order Cancel Message */
static unsigned
dissect_nsmequities_totalview_order_cancel_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v30(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_canceled_shares_v10(tvb, pinfo, tree, offset);

    return offset;
}

/* Trade Message */
static unsigned
dissect_nsmequities_totalview_trade_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    offset = parse_nsmequities_totalview_order_reference_number_v30(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_side(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_shares_v10(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_stock_v40(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_price_v10(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_match_number_v30(tvb, pinfo, tree, offset);
    offset = parse_nsmequities_totalview_contra_broker_code(tvb, pinfo, tree, offset);

    return offset;
}

/*
 * NsmEquities TotalView Parse Trees, a dispatch per distinct branch definition
 */

static const value_string nsmequities_totalview_client_packet_messages[] = {
    { NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_DEBUG_PACKET, "Debug Packet" },
    { NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_LOGIN_REQUEST_PACKET, "Login Request Packet" },
    { NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_UNSEQUENCED_DATA_PACKET, "Unsequenced Data Packet" },
    { NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_CLIENT_HEARTBEAT_PACKET, "Client Heartbeat Packet" },
    { NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_LOGOUT_REQUEST_PACKET, "Logout Request Packet" },
    { 0, NULL }
};

/* Client Payload: dispatch on client_packet_type */
static unsigned
dissect_nsmequities_totalview_client_packet_client_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t client_packet_type)
{
    switch (client_packet_type) {
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_DEBUG_PACKET:
        return dissect_nsmequities_totalview_debug_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_LOGIN_REQUEST_PACKET:
        return dissect_nsmequities_totalview_login_request_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_UNSEQUENCED_DATA_PACKET:
        return dissect_nsmequities_totalview_unsequenced_data_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_CLIENT_HEARTBEAT_PACKET: /* Client Heartbeat Packet */
        return offset;
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_LOGOUT_REQUEST_PACKET: /* Logout Request Packet */
        return offset;
    }

    return offset;
}

static const value_string nsmequities_totalview_client_packet_messages_v502023[] = {
    { NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_DEBUG_PACKET, "Debug Packet" },
    { NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_LOGIN_REQUEST_PACKET, "Login Request Packet" },
    { NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_UNSEQUENCED_DATA_PACKET, "Unsequenced Data Packet" },
    { NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_CLIENT_HEARTBEAT_PACKET, "Client Heartbeat" },
    { NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_LOGOUT_REQUEST_PACKET, "Logout Request" },
    { 0, NULL }
};

/* Client Payload: dispatch on client_packet_type */
static unsigned
dissect_nsmequities_totalview_client_packet_client_payload_v502023(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t client_packet_type)
{
    switch (client_packet_type) {
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_DEBUG_PACKET:
        return dissect_nsmequities_totalview_debug_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_LOGIN_REQUEST_PACKET:
        return dissect_nsmequities_totalview_login_request_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_UNSEQUENCED_DATA_PACKET:
        return dissect_nsmequities_totalview_unsequenced_data_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_CLIENT_HEARTBEAT_PACKET: /* Client Heartbeat */
        return offset;
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_LOGOUT_REQUEST_PACKET: /* Logout Request */
        return offset;
    }

    return offset;
}

static const value_string nsmequities_totalview_client_payload_messages_v32[] = {
    { NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_DEBUG_PACKET, "Debug Packet" },
    { NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_LOGIN_REQUEST_PACKET, "Login Request Packet" },
    { NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_UNSEQUENCED_DATA_PACKET, "Unsequenced Data Packet" },
    { 0, NULL }
};

/* Client Payload: dispatch on client_packet_type */
static unsigned
dissect_nsmequities_totalview_client_payload_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t client_packet_type)
{
    switch (client_packet_type) {
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_DEBUG_PACKET:
        return dissect_nsmequities_totalview_debug_packet_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_LOGIN_REQUEST_PACKET:
        return dissect_nsmequities_totalview_login_request_packet_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_UNSEQUENCED_DATA_PACKET:
        return dissect_nsmequities_totalview_unsequenced_data_packet_v32(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_client_payload_messages_v30[] = {
    { NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_DEBUG_PACKET, "Debug Packet" },
    { NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_LOGIN_REQUEST_PACKET, "Login Request Packet" },
    { NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_UNSEQUENCED_DATA_PACKET, "Unsequenced Data Packet" },
    { 0, NULL }
};

/* Client Payload: dispatch on client_packet_type */
static unsigned
dissect_nsmequities_totalview_client_payload_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t client_packet_type)
{
    switch (client_packet_type) {
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_DEBUG_PACKET:
        return dissect_nsmequities_totalview_debug_packet_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_LOGIN_REQUEST_PACKET:
        return dissect_nsmequities_totalview_login_request_packet_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_UNSEQUENCED_DATA_PACKET:
        return dissect_nsmequities_totalview_unsequenced_data_packet_v32(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_server_packet_messages[] = {
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET, "Debug Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET, "Login Accepted Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET, "Login Rejected Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET, "Sequenced Data Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SERVER_HEARTBEAT_PACKET, "Server Heartbeat Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_END_OF_SESSION_PACKET, "End Of Session Packet" },
    { 0, NULL }
};

/* Server Payload: dispatch on server_packet_type */
static unsigned
dissect_nsmequities_totalview_server_packet_server_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type)
{
    switch (server_packet_type) {
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET:
        return dissect_nsmequities_totalview_debug_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET:
        return dissect_nsmequities_totalview_login_accepted_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET:
        return dissect_nsmequities_totalview_login_rejected_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET:
        return dissect_nsmequities_totalview_sequenced_data_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SERVER_HEARTBEAT_PACKET: /* Server Heartbeat Packet */
        return offset;
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_END_OF_SESSION_PACKET: /* End Of Session Packet */
        return offset;
    }

    return offset;
}

static const value_string nsmequities_totalview_server_packet_messages_v502026[] = {
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET, "Debug Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET, "Login Accepted Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET, "Login Rejected Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET, "Sequenced Data Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SERVER_HEARTBEAT_PACKET, "Server Heartbeat Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_END_OF_SESSION_PACKET, "End Of Session Packet" },
    { 0, NULL }
};

/* Server Payload: dispatch on server_packet_type */
static unsigned
dissect_nsmequities_totalview_server_packet_server_payload_v502026(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type)
{
    switch (server_packet_type) {
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET:
        return dissect_nsmequities_totalview_debug_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET:
        return dissect_nsmequities_totalview_login_accepted_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET:
        return dissect_nsmequities_totalview_login_rejected_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET:
        return dissect_nsmequities_totalview_sequenced_data_packet_v502026(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SERVER_HEARTBEAT_PACKET: /* Server Heartbeat Packet */
        return offset;
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_END_OF_SESSION_PACKET: /* End Of Session Packet */
        return offset;
    }

    return offset;
}

static const value_string nsmequities_totalview_server_packet_messages_v502023[] = {
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET, "Debug Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET, "Login Accepted Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET, "Login Rejected Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET, "Sequenced Data Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SERVER_HEARTBEAT_PACKET, "Server Heartbeat" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_END_OF_SESSION_PACKET, "End Of Session" },
    { 0, NULL }
};

/* Server Payload: dispatch on server_packet_type */
static unsigned
dissect_nsmequities_totalview_server_packet_server_payload_v502023(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type)
{
    switch (server_packet_type) {
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET:
        return dissect_nsmequities_totalview_debug_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET:
        return dissect_nsmequities_totalview_login_accepted_packet_v502023(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET:
        return dissect_nsmequities_totalview_login_rejected_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET:
        return dissect_nsmequities_totalview_sequenced_data_packet_v502023(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SERVER_HEARTBEAT_PACKET: /* Server Heartbeat */
        return offset;
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_END_OF_SESSION_PACKET: /* End Of Session */
        return offset;
    }

    return offset;
}

static const value_string nsmequities_totalview_server_packet_messages_v502022[] = {
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET, "Debug Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET, "Login Accepted Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET, "Login Rejected Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET, "Sequenced Data Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SERVER_HEARTBEAT_PACKET, "Server Heartbeat" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_END_OF_SESSION_PACKET, "End Of Session" },
    { 0, NULL }
};

/* Server Payload: dispatch on server_packet_type */
static unsigned
dissect_nsmequities_totalview_server_packet_server_payload_v502022(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type)
{
    switch (server_packet_type) {
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET:
        return dissect_nsmequities_totalview_debug_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET:
        return dissect_nsmequities_totalview_login_accepted_packet_v502023(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET:
        return dissect_nsmequities_totalview_login_rejected_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET:
        return dissect_nsmequities_totalview_sequenced_data_packet_v502022(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SERVER_HEARTBEAT_PACKET: /* Server Heartbeat */
        return offset;
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_END_OF_SESSION_PACKET: /* End Of Session */
        return offset;
    }

    return offset;
}

static const value_string nsmequities_totalview_server_packet_messages_v502018[] = {
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET, "Debug Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET, "Login Accepted Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET, "Login Rejected Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET, "Sequenced Data Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SERVER_HEARTBEAT_PACKET, "Server Heartbeat" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_END_OF_SESSION_PACKET, "End Of Session" },
    { 0, NULL }
};

/* Server Payload: dispatch on server_packet_type */
static unsigned
dissect_nsmequities_totalview_server_packet_server_payload_v502018(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type)
{
    switch (server_packet_type) {
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET:
        return dissect_nsmequities_totalview_debug_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET:
        return dissect_nsmequities_totalview_login_accepted_packet_v502023(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET:
        return dissect_nsmequities_totalview_login_rejected_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET:
        return dissect_nsmequities_totalview_sequenced_data_packet_v502018(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SERVER_HEARTBEAT_PACKET: /* Server Heartbeat */
        return offset;
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_END_OF_SESSION_PACKET: /* End Of Session */
        return offset;
    }

    return offset;
}

static const value_string nsmequities_totalview_server_packet_messages_v502017[] = {
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET, "Debug Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET, "Login Accepted Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET, "Login Rejected Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET, "Sequenced Data Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SERVER_HEARTBEAT_PACKET, "Server Heartbeat" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_END_OF_SESSION_PACKET, "End Of Session" },
    { 0, NULL }
};

/* Server Payload: dispatch on server_packet_type */
static unsigned
dissect_nsmequities_totalview_server_packet_server_payload_v502017(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type)
{
    switch (server_packet_type) {
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET:
        return dissect_nsmequities_totalview_debug_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET:
        return dissect_nsmequities_totalview_login_accepted_packet_v502023(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET:
        return dissect_nsmequities_totalview_login_rejected_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET:
        return dissect_nsmequities_totalview_sequenced_data_packet_v502017(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SERVER_HEARTBEAT_PACKET: /* Server Heartbeat */
        return offset;
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_END_OF_SESSION_PACKET: /* End Of Session */
        return offset;
    }

    return offset;
}

static const value_string nsmequities_totalview_server_packet_messages_v41[] = {
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET, "Debug Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET, "Login Accepted Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET, "Login Rejected Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET, "Sequenced Data Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SERVER_HEARTBEAT_PACKET, "Server Heartbeat" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_END_OF_SESSION_PACKET, "End Of Session" },
    { 0, NULL }
};

/* Server Payload: dispatch on server_packet_type */
static unsigned
dissect_nsmequities_totalview_server_packet_server_payload_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type)
{
    switch (server_packet_type) {
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET:
        return dissect_nsmequities_totalview_debug_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET:
        return dissect_nsmequities_totalview_login_accepted_packet_v502023(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET:
        return dissect_nsmequities_totalview_login_rejected_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET:
        return dissect_nsmequities_totalview_sequenced_data_packet_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SERVER_HEARTBEAT_PACKET: /* Server Heartbeat */
        return offset;
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_END_OF_SESSION_PACKET: /* End Of Session */
        return offset;
    }

    return offset;
}

static const value_string nsmequities_totalview_server_payload_messages_v32[] = {
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET, "Debug Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET, "Login Accepted Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET, "Login Rejected Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET, "Sequenced Data Packet" },
    { 0, NULL }
};

/* Server Payload: dispatch on server_packet_type */
static unsigned
dissect_nsmequities_totalview_server_payload_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type)
{
    switch (server_packet_type) {
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET:
        return dissect_nsmequities_totalview_debug_packet_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET:
        return dissect_nsmequities_totalview_login_accepted_packet_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET:
        return dissect_nsmequities_totalview_login_rejected_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET:
        return dissect_nsmequities_totalview_sequenced_data_packet_v32(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_server_packet_messages_v40[] = {
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET, "Debug Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET, "Login Accepted Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET, "Login Rejected Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET, "Sequenced Data Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SERVER_HEARTBEAT_PACKET, "Server Heartbeat" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_END_OF_SESSION_PACKET, "End Of Session" },
    { 0, NULL }
};

/* Server Payload: dispatch on server_packet_type */
static unsigned
dissect_nsmequities_totalview_server_packet_server_payload_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type)
{
    switch (server_packet_type) {
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET:
        return dissect_nsmequities_totalview_debug_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET:
        return dissect_nsmequities_totalview_login_accepted_packet_v502023(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET:
        return dissect_nsmequities_totalview_login_rejected_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET:
        return dissect_nsmequities_totalview_sequenced_data_packet_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SERVER_HEARTBEAT_PACKET: /* Server Heartbeat */
        return offset;
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_END_OF_SESSION_PACKET: /* End Of Session */
        return offset;
    }

    return offset;
}

static const value_string nsmequities_totalview_server_payload_messages_v31[] = {
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET, "Debug Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET, "Login Accepted Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET, "Login Rejected Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET, "Sequenced Data Packet" },
    { 0, NULL }
};

/* Server Payload: dispatch on server_packet_type */
static unsigned
dissect_nsmequities_totalview_server_payload_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type)
{
    switch (server_packet_type) {
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET:
        return dissect_nsmequities_totalview_debug_packet_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET:
        return dissect_nsmequities_totalview_login_accepted_packet_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET:
        return dissect_nsmequities_totalview_login_rejected_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET:
        return dissect_nsmequities_totalview_sequenced_data_packet_v31(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_server_payload_messages_v31f[] = {
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET, "Debug Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET, "Login Accepted Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET, "Login Rejected Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET, "Sequenced Data Packet" },
    { 0, NULL }
};

/* Server Payload: dispatch on server_packet_type */
static unsigned
dissect_nsmequities_totalview_server_payload_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type)
{
    switch (server_packet_type) {
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET:
        return dissect_nsmequities_totalview_debug_packet_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET:
        return dissect_nsmequities_totalview_login_accepted_packet_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET:
        return dissect_nsmequities_totalview_login_rejected_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET:
        return dissect_nsmequities_totalview_sequenced_data_packet_v31f(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_server_packet_messages_v40f[] = {
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET, "Debug Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET, "Login Accepted Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET, "Login Rejected Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET, "Sequenced Data Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SERVER_HEARTBEAT_PACKET, "Server Heartbeat" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_END_OF_SESSION_PACKET, "End Of Session" },
    { 0, NULL }
};

/* Server Payload: dispatch on server_packet_type */
static unsigned
dissect_nsmequities_totalview_server_packet_server_payload_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type)
{
    switch (server_packet_type) {
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET:
        return dissect_nsmequities_totalview_debug_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET:
        return dissect_nsmequities_totalview_login_accepted_packet_v502023(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET:
        return dissect_nsmequities_totalview_login_rejected_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET:
        return dissect_nsmequities_totalview_sequenced_data_packet_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SERVER_HEARTBEAT_PACKET: /* Server Heartbeat */
        return offset;
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_END_OF_SESSION_PACKET: /* End Of Session */
        return offset;
    }

    return offset;
}

static const value_string nsmequities_totalview_server_payload_messages_v30[] = {
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET, "Debug Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET, "Login Accepted Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET, "Login Rejected Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET, "Sequenced Data Packet" },
    { 0, NULL }
};

/* Server Payload: dispatch on server_packet_type */
static unsigned
dissect_nsmequities_totalview_server_payload_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type)
{
    switch (server_packet_type) {
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET:
        return dissect_nsmequities_totalview_debug_packet_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET:
        return dissect_nsmequities_totalview_login_accepted_packet_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET:
        return dissect_nsmequities_totalview_login_rejected_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET:
        return dissect_nsmequities_totalview_sequenced_data_packet_v30(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_server_payload_messages_v20a[] = {
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET, "Debug Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET, "Login Accepted Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET, "Login Rejected Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET, "Sequenced Data Packet" },
    { 0, NULL }
};

/* Server Payload: dispatch on server_packet_type */
static unsigned
dissect_nsmequities_totalview_server_payload_v20a(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type)
{
    switch (server_packet_type) {
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET:
        return dissect_nsmequities_totalview_debug_packet_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET:
        return dissect_nsmequities_totalview_login_accepted_packet_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET:
        return dissect_nsmequities_totalview_login_rejected_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET:
        return dissect_nsmequities_totalview_sequenced_data_packet_v20a(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_server_payload_messages_v20[] = {
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET, "Debug Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET, "Login Accepted Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET, "Login Rejected Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET, "Sequenced Data Packet" },
    { 0, NULL }
};

/* Server Payload: dispatch on server_packet_type */
static unsigned
dissect_nsmequities_totalview_server_payload_v20(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type)
{
    switch (server_packet_type) {
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET:
        return dissect_nsmequities_totalview_debug_packet_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET:
        return dissect_nsmequities_totalview_login_accepted_packet_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET:
        return dissect_nsmequities_totalview_login_rejected_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET:
        return dissect_nsmequities_totalview_sequenced_data_packet_v20(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_server_payload_messages_v10[] = {
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET, "Debug Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET, "Login Accepted Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET, "Login Rejected Packet" },
    { NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET, "Sequenced Data Packet" },
    { 0, NULL }
};

/* Server Payload: dispatch on server_packet_type */
static unsigned
dissect_nsmequities_totalview_server_payload_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type)
{
    switch (server_packet_type) {
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET:
        return dissect_nsmequities_totalview_debug_packet_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET:
        return dissect_nsmequities_totalview_login_accepted_packet_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET:
        return dissect_nsmequities_totalview_login_rejected_packet(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET:
        return dissect_nsmequities_totalview_sequenced_data_packet_v10(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_sequenced_message_messages[] = {
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR, "Reg Sho Short Sale Price Test Restricted Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_DECLINE_LEVEL, "Mwcb Decline Level Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_STATUS_LEVEL, "Mwcb Status Level Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE, "Ipo Quoting Period Update" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_LULD_AUCTION_COLLAR, "Luld Auction Collar Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_OPERATIONAL_HALT, "Operational Halt Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order No Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_REPLACE, "Order Replace Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NON_CROSS_TRADE, "Non Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR, "Retail Price Improvement Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_DIRECT_LISTING_WITH_CAPITAL_RAISE_PRICE_DISCOVERY, "Direct Listing With Capital Raise Price Discovery Message" },
    { 0, NULL }
};

/* Sequenced Message: dispatch on sequenced_message_type */
static unsigned
dissect_nsmequities_totalview_sequenced_message(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t sequenced_message_type)
{
    switch (sequenced_message_type) {
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_DIRECTORY:
        return dissect_nsmequities_totalview_stock_directory(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_trading_action(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR:
        return dissect_nsmequities_totalview_reg_sho_short_sale_price_test_restricted_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return dissect_nsmequities_totalview_market_participant_position(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_DECLINE_LEVEL:
        return dissect_nsmequities_totalview_mwcb_decline_level(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_STATUS_LEVEL:
        return dissect_nsmequities_totalview_mwcb_status_level(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE:
        return dissect_nsmequities_totalview_ipo_quoting_period_update(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_LULD_AUCTION_COLLAR:
        return dissect_nsmequities_totalview_luld_auction_collar(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_OPERATIONAL_HALT:
        return dissect_nsmequities_totalview_operational_halt(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_no_mpid_attribution(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_with_mpid_attribution(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return dissect_nsmequities_totalview_order_executed_with_price(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_DELETE:
        return dissect_nsmequities_totalview_order_delete(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_REPLACE:
        return dissect_nsmequities_totalview_order_replace(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_non_cross_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_CROSS_TRADE:
        return dissect_nsmequities_totalview_cross_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return dissect_nsmequities_totalview_net_order_imbalance_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR:
        return dissect_nsmequities_totalview_retail_price_improvement_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_DIRECT_LISTING_WITH_CAPITAL_RAISE_PRICE_DISCOVERY:
        return dissect_nsmequities_totalview_direct_listing_with_capital_raise_price_discovery(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_sequenced_message_messages_v502026[] = {
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR, "Reg Sho Short Sale Price Test Restricted Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_DECLINE_LEVEL, "Mwcb Decline Level Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_STATUS_LEVEL, "Mwcb Status Level Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE, "Ipo Quoting Period Update" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_LULD_AUCTION_COLLAR, "Luld Auction Collar Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_OPERATIONAL_HALT, "Operational Halt Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order No Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_REPLACE, "Order Replace Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NON_CROSS_TRADE, "Non Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR, "Retail Price Improvement Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_DIRECT_LISTING_WITH_CAPITAL_RAISE_PRICE_DISCOVERY, "Direct Listing With Capital Raise Price Discovery Message" },
    { 0, NULL }
};

/* Sequenced Message: dispatch on sequenced_message_type */
static unsigned
dissect_nsmequities_totalview_sequenced_message_v502026(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t sequenced_message_type)
{
    switch (sequenced_message_type) {
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_DIRECTORY:
        return dissect_nsmequities_totalview_stock_directory_v502026(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_trading_action(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR:
        return dissect_nsmequities_totalview_reg_sho_short_sale_price_test_restricted_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return dissect_nsmequities_totalview_market_participant_position(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_DECLINE_LEVEL:
        return dissect_nsmequities_totalview_mwcb_decline_level(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_STATUS_LEVEL:
        return dissect_nsmequities_totalview_mwcb_status_level(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE:
        return dissect_nsmequities_totalview_ipo_quoting_period_update(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_LULD_AUCTION_COLLAR:
        return dissect_nsmequities_totalview_luld_auction_collar_v502026(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_OPERATIONAL_HALT:
        return dissect_nsmequities_totalview_operational_halt(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_no_mpid_attribution(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_with_mpid_attribution_v502026(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return dissect_nsmequities_totalview_order_executed_with_price(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_DELETE:
        return dissect_nsmequities_totalview_order_delete(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_REPLACE:
        return dissect_nsmequities_totalview_order_replace_v502026(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_non_cross_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_CROSS_TRADE:
        return dissect_nsmequities_totalview_cross_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return dissect_nsmequities_totalview_net_order_imbalance_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR:
        return dissect_nsmequities_totalview_retail_price_improvement_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_DIRECT_LISTING_WITH_CAPITAL_RAISE_PRICE_DISCOVERY:
        return dissect_nsmequities_totalview_direct_listing_with_capital_raise_price_discovery_v502026(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_sequenced_message_messages_v502023[] = {
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR, "Reg Sho Short Sale Price Test Restricted Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_DECLINE_LEVEL, "Mwcb Decline Level Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_STATUS_LEVEL, "Mwcb Status Level Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE, "Ipo Quoting Period Update" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_LULD_AUCTION_COLLAR, "Luld Auction Collar Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_OPERATIONAL_HALT, "Operational Halt Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order No Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_REPLACE, "Order Replace Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NON_CROSS_TRADE, "Non Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR, "Retail Price Improvement Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_DIRECT_LISTING_WITH_CAPITAL_RAISE_PRICE_DISCOVERY, "Direct Listing With Capital Raise Price Discovery Message" },
    { 0, NULL }
};

/* Sequenced Message: dispatch on sequenced_message_type */
static unsigned
dissect_nsmequities_totalview_sequenced_message_v502023(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t sequenced_message_type)
{
    switch (sequenced_message_type) {
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_DIRECTORY:
        return dissect_nsmequities_totalview_stock_directory_v502023(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_trading_action(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR:
        return dissect_nsmequities_totalview_reg_sho_short_sale_price_test_restricted_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return dissect_nsmequities_totalview_market_participant_position(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_DECLINE_LEVEL:
        return dissect_nsmequities_totalview_mwcb_decline_level(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_STATUS_LEVEL:
        return dissect_nsmequities_totalview_mwcb_status_level(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE:
        return dissect_nsmequities_totalview_ipo_quoting_period_update(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_LULD_AUCTION_COLLAR:
        return dissect_nsmequities_totalview_luld_auction_collar_v502023(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_OPERATIONAL_HALT:
        return dissect_nsmequities_totalview_operational_halt(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_no_mpid_attribution(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_with_mpid_attribution_v502023(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return dissect_nsmequities_totalview_order_executed_with_price(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_DELETE:
        return dissect_nsmequities_totalview_order_delete(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_REPLACE:
        return dissect_nsmequities_totalview_order_replace_v502023(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_non_cross_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_CROSS_TRADE:
        return dissect_nsmequities_totalview_cross_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return dissect_nsmequities_totalview_net_order_imbalance_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR:
        return dissect_nsmequities_totalview_retail_price_improvement_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_DIRECT_LISTING_WITH_CAPITAL_RAISE_PRICE_DISCOVERY:
        return dissect_nsmequities_totalview_direct_listing_with_capital_raise_price_discovery_v502026(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_sequenced_message_messages_v502022[] = {
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR, "Reg Sho Short Sale Price Test Restricted Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_DECLINE_LEVEL, "Mwcb Decline Level Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_STATUS_LEVEL, "Mwcb Status Level Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE, "Ipo Quoting Period Update" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_LULD_AUCTION_COLLAR, "Luld Auction Collar Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_OPERATIONAL_HALT, "Operational Halt Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order No Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_REPLACE, "Order Replace Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NON_CROSS_TRADE, "Non Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR, "Retail Price Improvement Indicator Message" },
    { 0, NULL }
};

/* Sequenced Message: dispatch on sequenced_message_type */
static unsigned
dissect_nsmequities_totalview_sequenced_message_v502022(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t sequenced_message_type)
{
    switch (sequenced_message_type) {
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_DIRECTORY:
        return dissect_nsmequities_totalview_stock_directory_v502022(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_trading_action(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR:
        return dissect_nsmequities_totalview_reg_sho_short_sale_price_test_restricted_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return dissect_nsmequities_totalview_market_participant_position(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_DECLINE_LEVEL:
        return dissect_nsmequities_totalview_mwcb_decline_level(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_STATUS_LEVEL:
        return dissect_nsmequities_totalview_mwcb_status_level(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE:
        return dissect_nsmequities_totalview_ipo_quoting_period_update(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_LULD_AUCTION_COLLAR:
        return dissect_nsmequities_totalview_luld_auction_collar_v502022(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_OPERATIONAL_HALT:
        return dissect_nsmequities_totalview_operational_halt(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_no_mpid_attribution(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_with_mpid_attribution_v502022(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return dissect_nsmequities_totalview_order_executed_with_price(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_DELETE:
        return dissect_nsmequities_totalview_order_delete(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_REPLACE:
        return dissect_nsmequities_totalview_order_replace_v502022(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_non_cross_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_CROSS_TRADE:
        return dissect_nsmequities_totalview_cross_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return dissect_nsmequities_totalview_net_order_imbalance_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR:
        return dissect_nsmequities_totalview_retail_price_improvement_indicator(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_sequenced_message_messages_v502018[] = {
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR, "Reg Sho Short Sale Price Test Restricted Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_DECLINE_LEVEL, "Mwcb Decline Level Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_STATUS_LEVEL, "Mwcb Status Level Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE, "Ipo Quoting Period Update" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_LULD_AUCTION_COLLAR, "Luld Auction Collar Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_OPERATIONAL_HALT, "Operational Halt Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order No Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_REPLACE, "Order Replace Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NON_CROSS_TRADE, "Non Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR, "Retail Price Improvement Indicator Message" },
    { 0, NULL }
};

/* Sequenced Message: dispatch on sequenced_message_type */
static unsigned
dissect_nsmequities_totalview_sequenced_message_v502018(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t sequenced_message_type)
{
    switch (sequenced_message_type) {
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_DIRECTORY:
        return dissect_nsmequities_totalview_stock_directory_v502018(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_trading_action(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR:
        return dissect_nsmequities_totalview_reg_sho_short_sale_price_test_restricted_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return dissect_nsmequities_totalview_market_participant_position(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_DECLINE_LEVEL:
        return dissect_nsmequities_totalview_mwcb_decline_level(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_STATUS_LEVEL:
        return dissect_nsmequities_totalview_mwcb_status_level(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE:
        return dissect_nsmequities_totalview_ipo_quoting_period_update(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_LULD_AUCTION_COLLAR:
        return dissect_nsmequities_totalview_luld_auction_collar_v502018(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_OPERATIONAL_HALT:
        return dissect_nsmequities_totalview_operational_halt(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_no_mpid_attribution(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_with_mpid_attribution_v502018(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return dissect_nsmequities_totalview_order_executed_with_price(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_DELETE:
        return dissect_nsmequities_totalview_order_delete(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_REPLACE:
        return dissect_nsmequities_totalview_order_replace_v502018(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_non_cross_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_CROSS_TRADE:
        return dissect_nsmequities_totalview_cross_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return dissect_nsmequities_totalview_net_order_imbalance_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR:
        return dissect_nsmequities_totalview_retail_price_improvement_indicator(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_sequenced_message_messages_v502017[] = {
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR, "Reg Sho Short Sale Price Test Restricted Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_DECLINE_LEVEL, "Mwcb Decline Level Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_STATUS_LEVEL, "Mwcb Status Level Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE, "Ipo Quoting Period Update" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_LULD_AUCTION_COLLAR, "Luld Auction Collar Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order No Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_REPLACE, "Order Replace Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NON_CROSS_TRADE, "Non Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR, "Retail Interest Message" },
    { 0, NULL }
};

/* Sequenced Message: dispatch on sequenced_message_type */
static unsigned
dissect_nsmequities_totalview_sequenced_message_v502017(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t sequenced_message_type)
{
    switch (sequenced_message_type) {
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_DIRECTORY:
        return dissect_nsmequities_totalview_stock_directory_v502017(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_trading_action(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR:
        return dissect_nsmequities_totalview_reg_sho_short_sale_price_test_restricted_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return dissect_nsmequities_totalview_market_participant_position(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_DECLINE_LEVEL:
        return dissect_nsmequities_totalview_mwcb_decline_level(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_STATUS_LEVEL:
        return dissect_nsmequities_totalview_mwcb_status_level(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE:
        return dissect_nsmequities_totalview_ipo_quoting_period_update(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_LULD_AUCTION_COLLAR:
        return dissect_nsmequities_totalview_luld_auction_collar_v502017(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_no_mpid_attribution(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_with_mpid_attribution_v502017(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return dissect_nsmequities_totalview_order_executed_with_price(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_DELETE:
        return dissect_nsmequities_totalview_order_delete(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_REPLACE:
        return dissect_nsmequities_totalview_order_replace_v502017(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_non_cross_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_CROSS_TRADE:
        return dissect_nsmequities_totalview_cross_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return dissect_nsmequities_totalview_net_order_imbalance_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR:
        return dissect_nsmequities_totalview_retail_interest(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_sequenced_message_messages_v41[] = {
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_TIMESTAMP, "Timestamp Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR, "Reg Sho Short Sale Price Test Restricted Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_REPLACE, "Order Replace Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NON_CROSS_TRADE, "Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR, "Retail Price Improvement Indicator Message" },
    { 0, NULL }
};

/* Sequenced Message: dispatch on sequenced_message_type */
static unsigned
dissect_nsmequities_totalview_sequenced_message_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t sequenced_message_type)
{
    switch (sequenced_message_type) {
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_TIMESTAMP:
        return dissect_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_DIRECTORY:
        return dissect_nsmequities_totalview_stock_directory_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_trading_action_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR:
        return dissect_nsmequities_totalview_reg_sho_short_sale_price_test_restricted_indicator_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return dissect_nsmequities_totalview_market_participant_position_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_with_mpid(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return dissect_nsmequities_totalview_order_executed_with_price_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_DELETE:
        return dissect_nsmequities_totalview_order_delete_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_REPLACE:
        return dissect_nsmequities_totalview_order_replace_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_CROSS_TRADE:
        return dissect_nsmequities_totalview_cross_trade_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return dissect_nsmequities_totalview_net_order_imbalance_indicator_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR:
        return dissect_nsmequities_totalview_retail_price_improvement_indicator_v41(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_sequenced_message_messages_v32[] = {
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_TIMESTAMP, "Seconds Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MILLISECONDS, "Milliseconds Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR, "Reg Sho Short Sale Price Test Restricted Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE, "Order Replace Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE, "Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR, "Retail Price Improvement Indicator Message" },
    { 0, NULL }
};

/* Sequenced Message: dispatch on message_type */
static unsigned
dissect_nsmequities_totalview_sequenced_message_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type)
{
    switch (message_type) {
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_TIMESTAMP:
        return dissect_nsmequities_totalview_seconds(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MILLISECONDS:
        return dissect_nsmequities_totalview_milliseconds(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY:
        return dissect_nsmequities_totalview_stock_directory_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_trading_action_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR:
        return dissect_nsmequities_totalview_reg_sho_short_sale_price_test_restricted_indicator_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return dissect_nsmequities_totalview_market_participant_position_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_with_mpid_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return dissect_nsmequities_totalview_order_executed_with_price_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE:
        return dissect_nsmequities_totalview_order_delete_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE:
        return dissect_nsmequities_totalview_order_replace_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_trade_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE:
        return dissect_nsmequities_totalview_cross_trade_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return dissect_nsmequities_totalview_net_order_imbalance_indicator_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR:
        return dissect_nsmequities_totalview_retail_price_improvement_indicator_v32(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_sequenced_message_messages_v40[] = {
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_TIMESTAMP, "Timestamp Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_REPLACE, "Order Replace Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NON_CROSS_TRADE, "Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { 0, NULL }
};

/* Sequenced Message: dispatch on sequenced_message_type */
static unsigned
dissect_nsmequities_totalview_sequenced_message_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t sequenced_message_type)
{
    switch (sequenced_message_type) {
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_TIMESTAMP:
        return dissect_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_DIRECTORY:
        return dissect_nsmequities_totalview_stock_directory_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_trading_action_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return dissect_nsmequities_totalview_market_participant_position_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_with_mpid_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return dissect_nsmequities_totalview_order_executed_with_price_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_DELETE:
        return dissect_nsmequities_totalview_order_delete_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_REPLACE:
        return dissect_nsmequities_totalview_order_replace_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_trade_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_CROSS_TRADE:
        return dissect_nsmequities_totalview_cross_trade_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return dissect_nsmequities_totalview_net_order_imbalance_indicator_v40(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_sequenced_message_messages_v31[] = {
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_TIMESTAMP, "Seconds Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MILLISECONDS, "Milliseconds Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE, "Order Replace Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE, "Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { 0, NULL }
};

/* Sequenced Message: dispatch on message_type */
static unsigned
dissect_nsmequities_totalview_sequenced_message_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type)
{
    switch (message_type) {
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_TIMESTAMP:
        return dissect_nsmequities_totalview_seconds(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MILLISECONDS:
        return dissect_nsmequities_totalview_milliseconds(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY:
        return dissect_nsmequities_totalview_stock_directory_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_trading_action_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return dissect_nsmequities_totalview_market_participant_position_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_with_mpid_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return dissect_nsmequities_totalview_order_executed_with_price_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE:
        return dissect_nsmequities_totalview_order_delete_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE:
        return dissect_nsmequities_totalview_order_replace_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_trade_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE:
        return dissect_nsmequities_totalview_cross_trade_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return dissect_nsmequities_totalview_net_order_imbalance_indicator_v31(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_sequenced_message_messages_v31f[] = {
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_TIMESTAMP, "Seconds Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MILLISECONDS, "Milliseconds Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE, "Order Replace Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_DECLINE_LEVEL, "Order Display Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE, "Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { 0, NULL }
};

/* Sequenced Message: dispatch on message_type */
static unsigned
dissect_nsmequities_totalview_sequenced_message_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type)
{
    switch (message_type) {
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_TIMESTAMP:
        return dissect_nsmequities_totalview_seconds(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MILLISECONDS:
        return dissect_nsmequities_totalview_milliseconds(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY:
        return dissect_nsmequities_totalview_stock_directory_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_trading_action_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return dissect_nsmequities_totalview_market_participant_position_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_v31f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_with_mpid_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return dissect_nsmequities_totalview_order_executed_with_price_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE:
        return dissect_nsmequities_totalview_order_delete_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE:
        return dissect_nsmequities_totalview_order_replace_v31f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_DECLINE_LEVEL:
        return dissect_nsmequities_totalview_order_display(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_trade_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE:
        return dissect_nsmequities_totalview_cross_trade_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return dissect_nsmequities_totalview_net_order_imbalance_indicator_v31(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_sequenced_message_messages_v40f[] = {
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_TIMESTAMP, "Timestamp Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_REPLACE, "Order Replace Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_DECLINE_LEVEL, "Order Display Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NON_CROSS_TRADE, "Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { 0, NULL }
};

/* Sequenced Message: dispatch on sequenced_message_type */
static unsigned
dissect_nsmequities_totalview_sequenced_message_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t sequenced_message_type)
{
    switch (sequenced_message_type) {
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_TIMESTAMP:
        return dissect_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_DIRECTORY:
        return dissect_nsmequities_totalview_stock_directory_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_trading_action_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return dissect_nsmequities_totalview_market_participant_position_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_with_mpid_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return dissect_nsmequities_totalview_order_executed_with_price_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_DELETE:
        return dissect_nsmequities_totalview_order_delete_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_ORDER_REPLACE:
        return dissect_nsmequities_totalview_order_replace_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_MWCB_DECLINE_LEVEL:
        return dissect_nsmequities_totalview_order_display_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_trade_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_CROSS_TRADE:
        return dissect_nsmequities_totalview_cross_trade_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_SEQUENCED_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return dissect_nsmequities_totalview_net_order_imbalance_indicator_v40f(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_sequenced_message_messages_v30[] = {
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_TIMESTAMP, "Seconds Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MILLISECONDS, "Milliseconds Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE, "Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { 0, NULL }
};

/* Sequenced Message: dispatch on message_type */
static unsigned
dissect_nsmequities_totalview_sequenced_message_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type)
{
    switch (message_type) {
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_TIMESTAMP:
        return dissect_nsmequities_totalview_seconds(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MILLISECONDS:
        return dissect_nsmequities_totalview_milliseconds(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY:
        return dissect_nsmequities_totalview_stock_directory_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_trading_action_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return dissect_nsmequities_totalview_market_participant_position_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_with_mpid_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return dissect_nsmequities_totalview_order_executed_with_price_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE:
        return dissect_nsmequities_totalview_order_delete_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_trade_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE:
        return dissect_nsmequities_totalview_cross_trade_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return dissect_nsmequities_totalview_net_order_imbalance_indicator_v31(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_sequenced_message_messages_v20a[] = {
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE, "Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Halt Status Message" },
    { 0, NULL }
};

/* Sequenced Message: dispatch on message_type */
static unsigned
dissect_nsmequities_totalview_sequenced_message_v20a(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type)
{
    switch (message_type) {
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_v20a(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_trade_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_halt_status(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_sequenced_message_messages_v20[] = {
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE, "Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { 0, NULL }
};

/* Sequenced Message: dispatch on message_type */
static unsigned
dissect_nsmequities_totalview_sequenced_message_v20(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type)
{
    switch (message_type) {
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_v20(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_trade_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade_v30(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_sequenced_message_messages_v10[] = {
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE, "Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { 0, NULL }
};

/* Sequenced Message: dispatch on message_type */
static unsigned
dissect_nsmequities_totalview_sequenced_message_v10(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type)
{
    switch (message_type) {
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_v10(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed_v10(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel_v10(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_trade_v10(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade_v30(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_packet_messages[] = {
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR, "Reg Sho Short Sale Price Test Restricted Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_DECLINE_LEVEL, "Mwcb Decline Level Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_STATUS_LEVEL, "Mwcb Status Level Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE, "Ipo Quoting Period Update" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_LULD_AUCTION_COLLAR, "Luld Auction Collar Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_OPERATIONAL_HALT, "Operational Halt Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order No Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE, "Order Replace Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE, "Non Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR, "Retail Price Improvement Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_DIRECT_LISTING_WITH_CAPITAL_RAISE_PRICE_DISCOVERY, "Direct Listing With Capital Raise Price Discovery Message" },
    { 0, NULL }
};

/* Payload: dispatch on message_type */
static unsigned
dissect_nsmequities_totalview_packet_payload(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type)
{
    switch (message_type) {
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY:
        return dissect_nsmequities_totalview_stock_directory(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_trading_action(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR:
        return dissect_nsmequities_totalview_reg_sho_short_sale_price_test_restricted_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return dissect_nsmequities_totalview_market_participant_position(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_DECLINE_LEVEL:
        return dissect_nsmequities_totalview_mwcb_decline_level(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_STATUS_LEVEL:
        return dissect_nsmequities_totalview_mwcb_status_level(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE:
        return dissect_nsmequities_totalview_ipo_quoting_period_update(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_LULD_AUCTION_COLLAR:
        return dissect_nsmequities_totalview_luld_auction_collar(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_OPERATIONAL_HALT:
        return dissect_nsmequities_totalview_operational_halt(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_no_mpid_attribution(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_with_mpid_attribution(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return dissect_nsmequities_totalview_order_executed_with_price(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE:
        return dissect_nsmequities_totalview_order_delete(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE:
        return dissect_nsmequities_totalview_order_replace(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_non_cross_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE:
        return dissect_nsmequities_totalview_cross_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return dissect_nsmequities_totalview_net_order_imbalance_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR:
        return dissect_nsmequities_totalview_retail_price_improvement_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_DIRECT_LISTING_WITH_CAPITAL_RAISE_PRICE_DISCOVERY:
        return dissect_nsmequities_totalview_direct_listing_with_capital_raise_price_discovery(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_packet_messages_v502026[] = {
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR, "Reg Sho Short Sale Price Test Restricted Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_DECLINE_LEVEL, "Mwcb Decline Level Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_STATUS_LEVEL, "Mwcb Status Level Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE, "Ipo Quoting Period Update" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_LULD_AUCTION_COLLAR, "Luld Auction Collar Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_OPERATIONAL_HALT, "Operational Halt Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order No Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE, "Order Replace Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE, "Non Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR, "Retail Price Improvement Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_DIRECT_LISTING_WITH_CAPITAL_RAISE_PRICE_DISCOVERY, "Direct Listing With Capital Raise Price Discovery Message" },
    { 0, NULL }
};

/* Payload: dispatch on message_type */
static unsigned
dissect_nsmequities_totalview_packet_payload_v502026(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type)
{
    switch (message_type) {
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY:
        return dissect_nsmequities_totalview_stock_directory_v502026(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_trading_action(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR:
        return dissect_nsmequities_totalview_reg_sho_short_sale_price_test_restricted_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return dissect_nsmequities_totalview_market_participant_position(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_DECLINE_LEVEL:
        return dissect_nsmequities_totalview_mwcb_decline_level(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_STATUS_LEVEL:
        return dissect_nsmequities_totalview_mwcb_status_level(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE:
        return dissect_nsmequities_totalview_ipo_quoting_period_update(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_LULD_AUCTION_COLLAR:
        return dissect_nsmequities_totalview_luld_auction_collar_v502026(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_OPERATIONAL_HALT:
        return dissect_nsmequities_totalview_operational_halt(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_no_mpid_attribution(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_with_mpid_attribution_v502026(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return dissect_nsmequities_totalview_order_executed_with_price(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE:
        return dissect_nsmequities_totalview_order_delete(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE:
        return dissect_nsmequities_totalview_order_replace_v502026(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_non_cross_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE:
        return dissect_nsmequities_totalview_cross_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return dissect_nsmequities_totalview_net_order_imbalance_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR:
        return dissect_nsmequities_totalview_retail_price_improvement_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_DIRECT_LISTING_WITH_CAPITAL_RAISE_PRICE_DISCOVERY:
        return dissect_nsmequities_totalview_direct_listing_with_capital_raise_price_discovery_v502026(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_packet_messages_v502023[] = {
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR, "Reg Sho Short Sale Price Test Restricted Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_DECLINE_LEVEL, "Mwcb Decline Level Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_STATUS_LEVEL, "Mwcb Status Level Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE, "Ipo Quoting Period Update" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_LULD_AUCTION_COLLAR, "Luld Auction Collar Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_OPERATIONAL_HALT, "Operational Halt Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order No Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE, "Order Replace Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE, "Non Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR, "Retail Price Improvement Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_DIRECT_LISTING_WITH_CAPITAL_RAISE_PRICE_DISCOVERY, "Direct Listing With Capital Raise Price Discovery Message" },
    { 0, NULL }
};

/* Payload: dispatch on message_type */
static unsigned
dissect_nsmequities_totalview_packet_payload_v502023(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type)
{
    switch (message_type) {
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY:
        return dissect_nsmequities_totalview_stock_directory_v502023(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_trading_action(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR:
        return dissect_nsmequities_totalview_reg_sho_short_sale_price_test_restricted_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return dissect_nsmequities_totalview_market_participant_position(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_DECLINE_LEVEL:
        return dissect_nsmequities_totalview_mwcb_decline_level(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_STATUS_LEVEL:
        return dissect_nsmequities_totalview_mwcb_status_level(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE:
        return dissect_nsmequities_totalview_ipo_quoting_period_update(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_LULD_AUCTION_COLLAR:
        return dissect_nsmequities_totalview_luld_auction_collar_v502023(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_OPERATIONAL_HALT:
        return dissect_nsmequities_totalview_operational_halt(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_no_mpid_attribution(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_with_mpid_attribution_v502023(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return dissect_nsmequities_totalview_order_executed_with_price(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE:
        return dissect_nsmequities_totalview_order_delete(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE:
        return dissect_nsmequities_totalview_order_replace_v502023(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_non_cross_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE:
        return dissect_nsmequities_totalview_cross_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return dissect_nsmequities_totalview_net_order_imbalance_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR:
        return dissect_nsmequities_totalview_retail_price_improvement_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_DIRECT_LISTING_WITH_CAPITAL_RAISE_PRICE_DISCOVERY:
        return dissect_nsmequities_totalview_direct_listing_with_capital_raise_price_discovery_v502026(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_packet_messages_v502022[] = {
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR, "Reg Sho Short Sale Price Test Restricted Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_DECLINE_LEVEL, "Mwcb Decline Level Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_STATUS_LEVEL, "Mwcb Status Level Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE, "Ipo Quoting Period Update" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_LULD_AUCTION_COLLAR, "Luld Auction Collar Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_OPERATIONAL_HALT, "Operational Halt Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order No Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE, "Order Replace Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE, "Non Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR, "Retail Price Improvement Indicator Message" },
    { 0, NULL }
};

/* Payload: dispatch on message_type */
static unsigned
dissect_nsmequities_totalview_packet_payload_v502022(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type)
{
    switch (message_type) {
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY:
        return dissect_nsmequities_totalview_stock_directory_v502022(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_trading_action(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR:
        return dissect_nsmequities_totalview_reg_sho_short_sale_price_test_restricted_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return dissect_nsmequities_totalview_market_participant_position(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_DECLINE_LEVEL:
        return dissect_nsmequities_totalview_mwcb_decline_level(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_STATUS_LEVEL:
        return dissect_nsmequities_totalview_mwcb_status_level(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE:
        return dissect_nsmequities_totalview_ipo_quoting_period_update(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_LULD_AUCTION_COLLAR:
        return dissect_nsmequities_totalview_luld_auction_collar_v502022(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_OPERATIONAL_HALT:
        return dissect_nsmequities_totalview_operational_halt(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_no_mpid_attribution(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_with_mpid_attribution_v502022(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return dissect_nsmequities_totalview_order_executed_with_price(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE:
        return dissect_nsmequities_totalview_order_delete(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE:
        return dissect_nsmequities_totalview_order_replace_v502022(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_non_cross_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE:
        return dissect_nsmequities_totalview_cross_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return dissect_nsmequities_totalview_net_order_imbalance_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR:
        return dissect_nsmequities_totalview_retail_price_improvement_indicator(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_packet_messages_v502018[] = {
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR, "Reg Sho Short Sale Price Test Restricted Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_DECLINE_LEVEL, "Mwcb Decline Level Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_STATUS_LEVEL, "Mwcb Status Level Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE, "Ipo Quoting Period Update" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_LULD_AUCTION_COLLAR, "Luld Auction Collar Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_OPERATIONAL_HALT, "Operational Halt Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order No Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE, "Order Replace Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE, "Non Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR, "Retail Price Improvement Indicator Message" },
    { 0, NULL }
};

/* Payload: dispatch on message_type */
static unsigned
dissect_nsmequities_totalview_packet_payload_v502018(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type)
{
    switch (message_type) {
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY:
        return dissect_nsmequities_totalview_stock_directory_v502018(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_trading_action(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR:
        return dissect_nsmequities_totalview_reg_sho_short_sale_price_test_restricted_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return dissect_nsmequities_totalview_market_participant_position(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_DECLINE_LEVEL:
        return dissect_nsmequities_totalview_mwcb_decline_level(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_STATUS_LEVEL:
        return dissect_nsmequities_totalview_mwcb_status_level(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE:
        return dissect_nsmequities_totalview_ipo_quoting_period_update(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_LULD_AUCTION_COLLAR:
        return dissect_nsmequities_totalview_luld_auction_collar_v502018(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_OPERATIONAL_HALT:
        return dissect_nsmequities_totalview_operational_halt(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_no_mpid_attribution(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_with_mpid_attribution_v502018(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return dissect_nsmequities_totalview_order_executed_with_price(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE:
        return dissect_nsmequities_totalview_order_delete(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE:
        return dissect_nsmequities_totalview_order_replace_v502018(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_non_cross_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE:
        return dissect_nsmequities_totalview_cross_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return dissect_nsmequities_totalview_net_order_imbalance_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR:
        return dissect_nsmequities_totalview_retail_price_improvement_indicator(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_packet_messages_v502017[] = {
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR, "Reg Sho Short Sale Price Test Restricted Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_DECLINE_LEVEL, "Mwcb Decline Level Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_STATUS_LEVEL, "Mwcb Status Level Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE, "Ipo Quoting Period Update" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_LULD_AUCTION_COLLAR, "Luld Auction Collar Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order No Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Attribution Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE, "Order Replace Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE, "Non Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR, "Retail Interest Message" },
    { 0, NULL }
};

/* Payload: dispatch on message_type */
static unsigned
dissect_nsmequities_totalview_packet_payload_v502017(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type)
{
    switch (message_type) {
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY:
        return dissect_nsmequities_totalview_stock_directory_v502017(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_trading_action(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR:
        return dissect_nsmequities_totalview_reg_sho_short_sale_price_test_restricted_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return dissect_nsmequities_totalview_market_participant_position(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_DECLINE_LEVEL:
        return dissect_nsmequities_totalview_mwcb_decline_level(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_STATUS_LEVEL:
        return dissect_nsmequities_totalview_mwcb_status_level(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE:
        return dissect_nsmequities_totalview_ipo_quoting_period_update(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_LULD_AUCTION_COLLAR:
        return dissect_nsmequities_totalview_luld_auction_collar_v502017(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_no_mpid_attribution(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_with_mpid_attribution_v502017(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return dissect_nsmequities_totalview_order_executed_with_price(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE:
        return dissect_nsmequities_totalview_order_delete(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE:
        return dissect_nsmequities_totalview_order_replace_v502017(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_non_cross_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE:
        return dissect_nsmequities_totalview_cross_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return dissect_nsmequities_totalview_net_order_imbalance_indicator(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR:
        return dissect_nsmequities_totalview_retail_interest(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_packet_messages_v41[] = {
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_TIMESTAMP, "Timestamp Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR, "Reg Sho Short Sale Price Test Restricted Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE, "Order Replace Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE, "Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR, "Retail Price Improvement Indicator Message" },
    { 0, NULL }
};

/* Payload: dispatch on message_type */
static unsigned
dissect_nsmequities_totalview_packet_payload_v41(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type)
{
    switch (message_type) {
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_TIMESTAMP:
        return dissect_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY:
        return dissect_nsmequities_totalview_stock_directory_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_trading_action_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR:
        return dissect_nsmequities_totalview_reg_sho_short_sale_price_test_restricted_indicator_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return dissect_nsmequities_totalview_market_participant_position_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_with_mpid(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return dissect_nsmequities_totalview_order_executed_with_price_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE:
        return dissect_nsmequities_totalview_order_delete_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE:
        return dissect_nsmequities_totalview_order_replace_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_trade(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE:
        return dissect_nsmequities_totalview_cross_trade_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return dissect_nsmequities_totalview_net_order_imbalance_indicator_v41(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR:
        return dissect_nsmequities_totalview_retail_price_improvement_indicator_v41(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_packet_messages_v32[] = {
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_TIMESTAMP, "Seconds Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MILLISECONDS, "Milliseconds Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR, "Reg Sho Short Sale Price Test Restricted Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE, "Order Replace Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE, "Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR, "Retail Price Improvement Indicator Message" },
    { 0, NULL }
};

/* Payload: dispatch on message_type */
static unsigned
dissect_nsmequities_totalview_packet_payload_v32(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type)
{
    switch (message_type) {
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_TIMESTAMP:
        return dissect_nsmequities_totalview_seconds(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MILLISECONDS:
        return dissect_nsmequities_totalview_milliseconds(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event_v32_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY:
        return dissect_nsmequities_totalview_stock_directory_v32_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_trading_action_v32_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR:
        return dissect_nsmequities_totalview_reg_sho_short_sale_price_test_restricted_indicator_v32_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return dissect_nsmequities_totalview_market_participant_position_v32_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_with_mpid_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed_v32_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return dissect_nsmequities_totalview_order_executed_with_price_v32_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel_v32_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE:
        return dissect_nsmequities_totalview_order_delete_v32_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE:
        return dissect_nsmequities_totalview_order_replace_v32_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_trade_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE:
        return dissect_nsmequities_totalview_cross_trade_v32_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade_v32_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return dissect_nsmequities_totalview_net_order_imbalance_indicator_v32_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR:
        return dissect_nsmequities_totalview_retail_price_improvement_indicator_v32_v32(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_packet_messages_v40[] = {
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_TIMESTAMP, "Timestamp Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE, "Order Replace Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE, "Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { 0, NULL }
};

/* Payload: dispatch on message_type */
static unsigned
dissect_nsmequities_totalview_packet_payload_v40(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type)
{
    switch (message_type) {
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_TIMESTAMP:
        return dissect_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY:
        return dissect_nsmequities_totalview_stock_directory_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_trading_action_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return dissect_nsmequities_totalview_market_participant_position_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_with_mpid_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return dissect_nsmequities_totalview_order_executed_with_price_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE:
        return dissect_nsmequities_totalview_order_delete_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE:
        return dissect_nsmequities_totalview_order_replace_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_trade_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE:
        return dissect_nsmequities_totalview_cross_trade_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return dissect_nsmequities_totalview_net_order_imbalance_indicator_v40(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_packet_messages_v31[] = {
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_TIMESTAMP, "Seconds Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MILLISECONDS, "Milliseconds Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE, "Order Replace Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE, "Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { 0, NULL }
};

/* Payload: dispatch on message_type */
static unsigned
dissect_nsmequities_totalview_packet_payload_v31(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type)
{
    switch (message_type) {
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_TIMESTAMP:
        return dissect_nsmequities_totalview_seconds(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MILLISECONDS:
        return dissect_nsmequities_totalview_milliseconds(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY:
        return dissect_nsmequities_totalview_stock_directory_v31_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_trading_action_v31_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return dissect_nsmequities_totalview_market_participant_position_v31_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_with_mpid_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return dissect_nsmequities_totalview_order_executed_with_price_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE:
        return dissect_nsmequities_totalview_order_delete_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE:
        return dissect_nsmequities_totalview_order_replace_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_trade_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE:
        return dissect_nsmequities_totalview_cross_trade_v31_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return dissect_nsmequities_totalview_net_order_imbalance_indicator_v31_v31(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_packet_messages_v31f[] = {
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_TIMESTAMP, "Seconds Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MILLISECONDS, "Milliseconds Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE, "Order Replace Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_DECLINE_LEVEL, "Order Display Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE, "Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { 0, NULL }
};

/* Payload: dispatch on message_type */
static unsigned
dissect_nsmequities_totalview_packet_payload_v31f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type)
{
    switch (message_type) {
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_TIMESTAMP:
        return dissect_nsmequities_totalview_seconds(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MILLISECONDS:
        return dissect_nsmequities_totalview_milliseconds(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event_v31f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY:
        return dissect_nsmequities_totalview_stock_directory_v31f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_trading_action_v31f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return dissect_nsmequities_totalview_market_participant_position_v31f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_v31f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_with_mpid_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed_v31f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return dissect_nsmequities_totalview_order_executed_with_price_v31f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel_v31f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE:
        return dissect_nsmequities_totalview_order_delete_v31f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE:
        return dissect_nsmequities_totalview_order_replace_v31f_v31f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_DECLINE_LEVEL:
        return dissect_nsmequities_totalview_order_display(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_trade_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE:
        return dissect_nsmequities_totalview_cross_trade_v31f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade_v31f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return dissect_nsmequities_totalview_net_order_imbalance_indicator_v31f(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_packet_messages_v40f[] = {
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_TIMESTAMP, "Timestamp Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE, "Order Replace Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_DECLINE_LEVEL, "Order Display Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE, "Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { 0, NULL }
};

/* Payload: dispatch on message_type */
static unsigned
dissect_nsmequities_totalview_packet_payload_v40f(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type)
{
    switch (message_type) {
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_TIMESTAMP:
        return dissect_nsmequities_totalview_timestamp(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY:
        return dissect_nsmequities_totalview_stock_directory_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_trading_action_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return dissect_nsmequities_totalview_market_participant_position_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_with_mpid_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return dissect_nsmequities_totalview_order_executed_with_price_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE:
        return dissect_nsmequities_totalview_order_delete_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE:
        return dissect_nsmequities_totalview_order_replace_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_DECLINE_LEVEL:
        return dissect_nsmequities_totalview_order_display_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_trade_v40(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE:
        return dissect_nsmequities_totalview_cross_trade_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade_v40f(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return dissect_nsmequities_totalview_net_order_imbalance_indicator_v40f(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_payload_messages_v30[] = {
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_TIMESTAMP, "Seconds Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MILLISECONDS, "Milliseconds Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY, "Stock Directory Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Trading Action Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION, "Market Participant Position Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION, "Add Order With Mpid Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE, "Order Executed With Price Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE, "Order Delete Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE, "Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE, "Cross Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR, "Net Order Imbalance Indicator Message" },
    { 0, NULL }
};

/* Payload: dispatch on message_type */
static unsigned
dissect_nsmequities_totalview_payload_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type)
{
    switch (message_type) {
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_TIMESTAMP:
        return dissect_nsmequities_totalview_seconds(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MILLISECONDS:
        return dissect_nsmequities_totalview_milliseconds(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY:
        return dissect_nsmequities_totalview_stock_directory_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_trading_action_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return dissect_nsmequities_totalview_market_participant_position_v31(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_with_mpid_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return dissect_nsmequities_totalview_order_executed_with_price_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE:
        return dissect_nsmequities_totalview_order_delete_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_trade_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE:
        return dissect_nsmequities_totalview_cross_trade_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return dissect_nsmequities_totalview_net_order_imbalance_indicator_v31(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_payload_messages_v20a[] = {
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE, "Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION, "Stock Halt Status Message" },
    { 0, NULL }
};

/* Payload: dispatch on message_type */
static unsigned
dissect_nsmequities_totalview_payload_v20a(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type)
{
    switch (message_type) {
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_v20a(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_trade_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return dissect_nsmequities_totalview_stock_halt_status(tvb, pinfo, tree, offset);
    }

    return offset;
}

static const value_string nsmequities_totalview_payload_messages_v20[] = {
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT, "System Event Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION, "Add Order Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED, "Order Executed Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL, "Order Cancel Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE, "Trade Message" },
    { NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE, "Broken Trade Message" },
    { 0, NULL }
};

/* Payload: dispatch on message_type */
static unsigned
dissect_nsmequities_totalview_payload_v20(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type)
{
    switch (message_type) {
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT:
        return dissect_nsmequities_totalview_system_event_v32(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return dissect_nsmequities_totalview_add_order_v20(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED:
        return dissect_nsmequities_totalview_order_executed_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL:
        return dissect_nsmequities_totalview_order_cancel_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE:
        return dissect_nsmequities_totalview_trade_v30(tvb, pinfo, tree, offset);
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE:
        return dissect_nsmequities_totalview_broken_trade_v30(tvb, pinfo, tree, offset);
    }

    return offset;
}

/* Show preference of the dispatched message */
static bool
nsmequities_totalview_client_packet_show(uint32_t client_packet_type)
{
    switch (client_packet_type) {
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_DEBUG_PACKET:
        return nsmequities_totalview_show_session_messages;
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_LOGIN_REQUEST_PACKET:
        return nsmequities_totalview_show_session_messages;
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_UNSEQUENCED_DATA_PACKET:
        return nsmequities_totalview_show_session_messages;
    }

    return true;
}

typedef struct nsmequities_totalview_client_packet_parse nsmequities_totalview_client_packet_parse;

struct nsmequities_totalview_client_packet_parse {
    const value_string *messages;
    unsigned (*dissect)(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t client_packet_type);
};

static const nsmequities_totalview_client_packet_parse nsmequities_totalview_client_packet_parse_v52 = { nsmequities_totalview_client_packet_messages, dissect_nsmequities_totalview_client_packet_client_payload };
static const nsmequities_totalview_client_packet_parse nsmequities_totalview_client_packet_parse_v502026 = { nsmequities_totalview_client_packet_messages, dissect_nsmequities_totalview_client_packet_client_payload };
static const nsmequities_totalview_client_packet_parse nsmequities_totalview_client_packet_parse_v502023 = { nsmequities_totalview_client_packet_messages_v502023, dissect_nsmequities_totalview_client_packet_client_payload_v502023 };
static const nsmequities_totalview_client_packet_parse nsmequities_totalview_client_packet_parse_v502022 = { nsmequities_totalview_client_packet_messages_v502023, dissect_nsmequities_totalview_client_packet_client_payload_v502023 };
static const nsmequities_totalview_client_packet_parse nsmequities_totalview_client_packet_parse_v502018 = { nsmequities_totalview_client_packet_messages_v502023, dissect_nsmequities_totalview_client_packet_client_payload_v502023 };
static const nsmequities_totalview_client_packet_parse nsmequities_totalview_client_packet_parse_v502017 = { nsmequities_totalview_client_packet_messages_v502023, dissect_nsmequities_totalview_client_packet_client_payload_v502023 };
static const nsmequities_totalview_client_packet_parse nsmequities_totalview_client_packet_parse_v41 = { nsmequities_totalview_client_packet_messages_v502023, dissect_nsmequities_totalview_client_packet_client_payload_v502023 };
static const nsmequities_totalview_client_packet_parse nsmequities_totalview_client_packet_parse_v32 = { nsmequities_totalview_client_payload_messages_v32, dissect_nsmequities_totalview_client_payload_v32 };
static const nsmequities_totalview_client_packet_parse nsmequities_totalview_client_packet_parse_v40 = { nsmequities_totalview_client_packet_messages_v502023, dissect_nsmequities_totalview_client_packet_client_payload_v502023 };
static const nsmequities_totalview_client_packet_parse nsmequities_totalview_client_packet_parse_v31 = { nsmequities_totalview_client_payload_messages_v32, dissect_nsmequities_totalview_client_payload_v32 };
static const nsmequities_totalview_client_packet_parse nsmequities_totalview_client_packet_parse_v31f = { nsmequities_totalview_client_payload_messages_v32, dissect_nsmequities_totalview_client_payload_v32 };
static const nsmequities_totalview_client_packet_parse nsmequities_totalview_client_packet_parse_v40f = { nsmequities_totalview_client_packet_messages_v502023, dissect_nsmequities_totalview_client_packet_client_payload_v502023 };
static const nsmequities_totalview_client_packet_parse nsmequities_totalview_client_packet_parse_v30 = { nsmequities_totalview_client_payload_messages_v30, dissect_nsmequities_totalview_client_payload_v30 };
static const nsmequities_totalview_client_packet_parse nsmequities_totalview_client_packet_parse_v20a = { nsmequities_totalview_client_payload_messages_v30, dissect_nsmequities_totalview_client_payload_v30 };
static const nsmequities_totalview_client_packet_parse nsmequities_totalview_client_packet_parse_v20 = { nsmequities_totalview_client_payload_messages_v30, dissect_nsmequities_totalview_client_payload_v30 };
static const nsmequities_totalview_client_packet_parse nsmequities_totalview_client_packet_parse_v10 = { nsmequities_totalview_client_payload_messages_v30, dissect_nsmequities_totalview_client_payload_v30 };

/* Parse tree of the selected version */
static const nsmequities_totalview_client_packet_parse *
nsmequities_totalview_client_packet_parse_for(int version)
{
    switch (version) {
    case NSMEQUITIES_TOTALVIEW_VERSION_5_0_2026:
        return &nsmequities_totalview_client_packet_parse_v502026;
    case NSMEQUITIES_TOTALVIEW_VERSION_5_0_2023:
        return &nsmequities_totalview_client_packet_parse_v502023;
    case NSMEQUITIES_TOTALVIEW_VERSION_5_0_2022:
        return &nsmequities_totalview_client_packet_parse_v502022;
    case NSMEQUITIES_TOTALVIEW_VERSION_5_0_2018:
        return &nsmequities_totalview_client_packet_parse_v502018;
    case NSMEQUITIES_TOTALVIEW_VERSION_5_0_2017:
        return &nsmequities_totalview_client_packet_parse_v502017;
    case NSMEQUITIES_TOTALVIEW_VERSION_4_1:
        return &nsmequities_totalview_client_packet_parse_v41;
    case NSMEQUITIES_TOTALVIEW_VERSION_3_2:
        return &nsmequities_totalview_client_packet_parse_v32;
    case NSMEQUITIES_TOTALVIEW_VERSION_4_0:
        return &nsmequities_totalview_client_packet_parse_v40;
    case NSMEQUITIES_TOTALVIEW_VERSION_3_1:
        return &nsmequities_totalview_client_packet_parse_v31;
    case NSMEQUITIES_TOTALVIEW_VERSION_3_1_f:
        return &nsmequities_totalview_client_packet_parse_v31f;
    case NSMEQUITIES_TOTALVIEW_VERSION_4_0_f:
        return &nsmequities_totalview_client_packet_parse_v40f;
    case NSMEQUITIES_TOTALVIEW_VERSION_3_0:
        return &nsmequities_totalview_client_packet_parse_v30;
    case NSMEQUITIES_TOTALVIEW_VERSION_2_0_a:
        return &nsmequities_totalview_client_packet_parse_v20a;
    case NSMEQUITIES_TOTALVIEW_VERSION_2_0:
        return &nsmequities_totalview_client_packet_parse_v20;
    case NSMEQUITIES_TOTALVIEW_VERSION_1_0:
        return &nsmequities_totalview_client_packet_parse_v10;
    default:
        return &nsmequities_totalview_client_packet_parse_v52;
    }
}

/* Show preference of the dispatched message */
static bool
nsmequities_totalview_server_packet_show(uint32_t server_packet_type)
{
    switch (server_packet_type) {
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET:
        return nsmequities_totalview_show_session_messages;
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET:
        return nsmequities_totalview_show_session_messages;
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET:
        return nsmequities_totalview_show_session_messages;
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET:
        return nsmequities_totalview_show_session_messages;
    }

    return true;
}

typedef struct nsmequities_totalview_server_packet_parse nsmequities_totalview_server_packet_parse;

struct nsmequities_totalview_server_packet_parse {
    const value_string *messages;
    unsigned (*dissect)(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t server_packet_type);
};

static const nsmequities_totalview_server_packet_parse nsmequities_totalview_server_packet_parse_v52 = { nsmequities_totalview_server_packet_messages, dissect_nsmequities_totalview_server_packet_server_payload };
static const nsmequities_totalview_server_packet_parse nsmequities_totalview_server_packet_parse_v502026 = { nsmequities_totalview_server_packet_messages_v502026, dissect_nsmequities_totalview_server_packet_server_payload_v502026 };
static const nsmequities_totalview_server_packet_parse nsmequities_totalview_server_packet_parse_v502023 = { nsmequities_totalview_server_packet_messages_v502023, dissect_nsmequities_totalview_server_packet_server_payload_v502023 };
static const nsmequities_totalview_server_packet_parse nsmequities_totalview_server_packet_parse_v502022 = { nsmequities_totalview_server_packet_messages_v502022, dissect_nsmequities_totalview_server_packet_server_payload_v502022 };
static const nsmequities_totalview_server_packet_parse nsmequities_totalview_server_packet_parse_v502018 = { nsmequities_totalview_server_packet_messages_v502018, dissect_nsmequities_totalview_server_packet_server_payload_v502018 };
static const nsmequities_totalview_server_packet_parse nsmequities_totalview_server_packet_parse_v502017 = { nsmequities_totalview_server_packet_messages_v502017, dissect_nsmequities_totalview_server_packet_server_payload_v502017 };
static const nsmequities_totalview_server_packet_parse nsmequities_totalview_server_packet_parse_v41 = { nsmequities_totalview_server_packet_messages_v41, dissect_nsmequities_totalview_server_packet_server_payload_v41 };
static const nsmequities_totalview_server_packet_parse nsmequities_totalview_server_packet_parse_v32 = { nsmequities_totalview_server_payload_messages_v32, dissect_nsmequities_totalview_server_payload_v32 };
static const nsmequities_totalview_server_packet_parse nsmequities_totalview_server_packet_parse_v40 = { nsmequities_totalview_server_packet_messages_v40, dissect_nsmequities_totalview_server_packet_server_payload_v40 };
static const nsmequities_totalview_server_packet_parse nsmequities_totalview_server_packet_parse_v31 = { nsmequities_totalview_server_payload_messages_v31, dissect_nsmequities_totalview_server_payload_v31 };
static const nsmequities_totalview_server_packet_parse nsmequities_totalview_server_packet_parse_v31f = { nsmequities_totalview_server_payload_messages_v31f, dissect_nsmequities_totalview_server_payload_v31f };
static const nsmequities_totalview_server_packet_parse nsmequities_totalview_server_packet_parse_v40f = { nsmequities_totalview_server_packet_messages_v40f, dissect_nsmequities_totalview_server_packet_server_payload_v40f };
static const nsmequities_totalview_server_packet_parse nsmequities_totalview_server_packet_parse_v30 = { nsmequities_totalview_server_payload_messages_v30, dissect_nsmequities_totalview_server_payload_v30 };
static const nsmequities_totalview_server_packet_parse nsmequities_totalview_server_packet_parse_v20a = { nsmequities_totalview_server_payload_messages_v20a, dissect_nsmequities_totalview_server_payload_v20a };
static const nsmequities_totalview_server_packet_parse nsmequities_totalview_server_packet_parse_v20 = { nsmequities_totalview_server_payload_messages_v20, dissect_nsmequities_totalview_server_payload_v20 };
static const nsmequities_totalview_server_packet_parse nsmequities_totalview_server_packet_parse_v10 = { nsmequities_totalview_server_payload_messages_v10, dissect_nsmequities_totalview_server_payload_v10 };

/* Parse tree of the selected version */
static const nsmequities_totalview_server_packet_parse *
nsmequities_totalview_server_packet_parse_for(int version)
{
    switch (version) {
    case NSMEQUITIES_TOTALVIEW_VERSION_5_0_2026:
        return &nsmequities_totalview_server_packet_parse_v502026;
    case NSMEQUITIES_TOTALVIEW_VERSION_5_0_2023:
        return &nsmequities_totalview_server_packet_parse_v502023;
    case NSMEQUITIES_TOTALVIEW_VERSION_5_0_2022:
        return &nsmequities_totalview_server_packet_parse_v502022;
    case NSMEQUITIES_TOTALVIEW_VERSION_5_0_2018:
        return &nsmequities_totalview_server_packet_parse_v502018;
    case NSMEQUITIES_TOTALVIEW_VERSION_5_0_2017:
        return &nsmequities_totalview_server_packet_parse_v502017;
    case NSMEQUITIES_TOTALVIEW_VERSION_4_1:
        return &nsmequities_totalview_server_packet_parse_v41;
    case NSMEQUITIES_TOTALVIEW_VERSION_3_2:
        return &nsmequities_totalview_server_packet_parse_v32;
    case NSMEQUITIES_TOTALVIEW_VERSION_4_0:
        return &nsmequities_totalview_server_packet_parse_v40;
    case NSMEQUITIES_TOTALVIEW_VERSION_3_1:
        return &nsmequities_totalview_server_packet_parse_v31;
    case NSMEQUITIES_TOTALVIEW_VERSION_3_1_f:
        return &nsmequities_totalview_server_packet_parse_v31f;
    case NSMEQUITIES_TOTALVIEW_VERSION_4_0_f:
        return &nsmequities_totalview_server_packet_parse_v40f;
    case NSMEQUITIES_TOTALVIEW_VERSION_3_0:
        return &nsmequities_totalview_server_packet_parse_v30;
    case NSMEQUITIES_TOTALVIEW_VERSION_2_0_a:
        return &nsmequities_totalview_server_packet_parse_v20a;
    case NSMEQUITIES_TOTALVIEW_VERSION_2_0:
        return &nsmequities_totalview_server_packet_parse_v20;
    case NSMEQUITIES_TOTALVIEW_VERSION_1_0:
        return &nsmequities_totalview_server_packet_parse_v10;
    default:
        return &nsmequities_totalview_server_packet_parse_v52;
    }
}

/* Show preference of the dispatched message */
static bool
nsmequities_totalview_packet_show(uint32_t message_type)
{
    switch (message_type) {
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT:
        return nsmequities_totalview_show_application_messages;
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY:
        return nsmequities_totalview_show_application_messages;
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION:
        return nsmequities_totalview_show_application_messages;
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR:
        return nsmequities_totalview_show_application_messages;
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION:
        return nsmequities_totalview_show_application_messages;
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_DECLINE_LEVEL:
        return nsmequities_totalview_show_application_messages;
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MWCB_STATUS_LEVEL:
        return nsmequities_totalview_show_application_messages;
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_IPO_QUOTING_PERIOD_UPDATE:
        return nsmequities_totalview_show_application_messages;
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_LULD_AUCTION_COLLAR:
        return nsmequities_totalview_show_application_messages;
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_OPERATIONAL_HALT:
        return nsmequities_totalview_show_application_messages;
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION:
        return nsmequities_totalview_show_application_messages;
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION:
        return nsmequities_totalview_show_application_messages;
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED:
        return nsmequities_totalview_show_application_messages;
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE:
        return nsmequities_totalview_show_application_messages;
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL:
        return nsmequities_totalview_show_application_messages;
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE:
        return nsmequities_totalview_show_application_messages;
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE:
        return nsmequities_totalview_show_application_messages;
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE:
        return nsmequities_totalview_show_application_messages;
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE:
        return nsmequities_totalview_show_application_messages;
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE:
        return nsmequities_totalview_show_application_messages;
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR:
        return nsmequities_totalview_show_application_messages;
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR:
        return nsmequities_totalview_show_application_messages;
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_DIRECT_LISTING_WITH_CAPITAL_RAISE_PRICE_DISCOVERY:
        return nsmequities_totalview_show_application_messages;
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_TIMESTAMP:
        return nsmequities_totalview_show_application_messages;
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MILLISECONDS:
        return nsmequities_totalview_show_application_messages;
    }

    return true;
}

typedef struct nsmequities_totalview_packet_parse nsmequities_totalview_packet_parse;

static unsigned dissect_nsmequities_totalview_packet_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_packet_header_v502026(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_packet_header_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_packet_header_v20a(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
static unsigned dissect_nsmequities_totalview_packet_message(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const nsmequities_totalview_packet_parse *parse);
static unsigned dissect_nsmequities_totalview_packet_message_v502026(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const nsmequities_totalview_packet_parse *parse);
static unsigned dissect_nsmequities_totalview_packet_message_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const nsmequities_totalview_packet_parse *parse);
static unsigned dissect_nsmequities_totalview_packet_message_v20a(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const nsmequities_totalview_packet_parse *parse);
static uint32_t dissect_nsmequities_totalview_packet_count(tvbuff_t *tvb);
static uint32_t dissect_nsmequities_totalview_packet_count_v502026(tvbuff_t *tvb);
static uint32_t dissect_nsmequities_totalview_packet_count_v30(tvbuff_t *tvb);
static uint32_t dissect_nsmequities_totalview_packet_count_v20a(tvbuff_t *tvb);

struct nsmequities_totalview_packet_parse {
    const value_string *messages;
    unsigned (*dissect)(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t message_type);
    unsigned (*header)(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset);
    unsigned (*message)(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const nsmequities_totalview_packet_parse *parse);
    uint32_t (*count)(tvbuff_t *tvb);
};

static const nsmequities_totalview_packet_parse nsmequities_totalview_packet_parse_v52 = { nsmequities_totalview_packet_messages, dissect_nsmequities_totalview_packet_payload, dissect_nsmequities_totalview_packet_header, dissect_nsmequities_totalview_packet_message, dissect_nsmequities_totalview_packet_count };
static const nsmequities_totalview_packet_parse nsmequities_totalview_packet_parse_v502026 = { nsmequities_totalview_packet_messages_v502026, dissect_nsmequities_totalview_packet_payload_v502026, dissect_nsmequities_totalview_packet_header_v502026, dissect_nsmequities_totalview_packet_message_v502026, dissect_nsmequities_totalview_packet_count_v502026 };
static const nsmequities_totalview_packet_parse nsmequities_totalview_packet_parse_v502023 = { nsmequities_totalview_packet_messages_v502023, dissect_nsmequities_totalview_packet_payload_v502023, dissect_nsmequities_totalview_packet_header_v502026, dissect_nsmequities_totalview_packet_message_v502026, dissect_nsmequities_totalview_packet_count_v502026 };
static const nsmequities_totalview_packet_parse nsmequities_totalview_packet_parse_v502022 = { nsmequities_totalview_packet_messages_v502022, dissect_nsmequities_totalview_packet_payload_v502022, dissect_nsmequities_totalview_packet_header_v502026, dissect_nsmequities_totalview_packet_message_v502026, dissect_nsmequities_totalview_packet_count_v502026 };
static const nsmequities_totalview_packet_parse nsmequities_totalview_packet_parse_v502018 = { nsmequities_totalview_packet_messages_v502018, dissect_nsmequities_totalview_packet_payload_v502018, dissect_nsmequities_totalview_packet_header_v502026, dissect_nsmequities_totalview_packet_message_v502026, dissect_nsmequities_totalview_packet_count_v502026 };
static const nsmequities_totalview_packet_parse nsmequities_totalview_packet_parse_v502017 = { nsmequities_totalview_packet_messages_v502017, dissect_nsmequities_totalview_packet_payload_v502017, dissect_nsmequities_totalview_packet_header_v502026, dissect_nsmequities_totalview_packet_message_v502026, dissect_nsmequities_totalview_packet_count_v502026 };
static const nsmequities_totalview_packet_parse nsmequities_totalview_packet_parse_v41 = { nsmequities_totalview_packet_messages_v41, dissect_nsmequities_totalview_packet_payload_v41, dissect_nsmequities_totalview_packet_header_v502026, dissect_nsmequities_totalview_packet_message_v502026, dissect_nsmequities_totalview_packet_count_v502026 };
static const nsmequities_totalview_packet_parse nsmequities_totalview_packet_parse_v32 = { nsmequities_totalview_packet_messages_v32, dissect_nsmequities_totalview_packet_payload_v32, dissect_nsmequities_totalview_packet_header_v502026, dissect_nsmequities_totalview_packet_message_v502026, dissect_nsmequities_totalview_packet_count_v502026 };
static const nsmequities_totalview_packet_parse nsmequities_totalview_packet_parse_v40 = { nsmequities_totalview_packet_messages_v40, dissect_nsmequities_totalview_packet_payload_v40, dissect_nsmequities_totalview_packet_header_v502026, dissect_nsmequities_totalview_packet_message_v502026, dissect_nsmequities_totalview_packet_count_v502026 };
static const nsmequities_totalview_packet_parse nsmequities_totalview_packet_parse_v31 = { nsmequities_totalview_packet_messages_v31, dissect_nsmequities_totalview_packet_payload_v31, dissect_nsmequities_totalview_packet_header_v502026, dissect_nsmequities_totalview_packet_message_v502026, dissect_nsmequities_totalview_packet_count_v502026 };
static const nsmequities_totalview_packet_parse nsmequities_totalview_packet_parse_v31f = { nsmequities_totalview_packet_messages_v31f, dissect_nsmequities_totalview_packet_payload_v31f, dissect_nsmequities_totalview_packet_header_v502026, dissect_nsmequities_totalview_packet_message_v502026, dissect_nsmequities_totalview_packet_count_v502026 };
static const nsmequities_totalview_packet_parse nsmequities_totalview_packet_parse_v40f = { nsmequities_totalview_packet_messages_v40f, dissect_nsmequities_totalview_packet_payload_v40f, dissect_nsmequities_totalview_packet_header_v502026, dissect_nsmequities_totalview_packet_message_v502026, dissect_nsmequities_totalview_packet_count_v502026 };
static const nsmequities_totalview_packet_parse nsmequities_totalview_packet_parse_v30 = { nsmequities_totalview_payload_messages_v30, dissect_nsmequities_totalview_payload_v30, dissect_nsmequities_totalview_packet_header_v30, dissect_nsmequities_totalview_packet_message_v30, dissect_nsmequities_totalview_packet_count_v30 };
static const nsmequities_totalview_packet_parse nsmequities_totalview_packet_parse_v20a = { nsmequities_totalview_payload_messages_v20a, dissect_nsmequities_totalview_payload_v20a, dissect_nsmequities_totalview_packet_header_v20a, dissect_nsmequities_totalview_packet_message_v20a, dissect_nsmequities_totalview_packet_count_v20a };
static const nsmequities_totalview_packet_parse nsmequities_totalview_packet_parse_v20 = { nsmequities_totalview_payload_messages_v20, dissect_nsmequities_totalview_payload_v20, dissect_nsmequities_totalview_packet_header_v20a, dissect_nsmequities_totalview_packet_message_v20a, dissect_nsmequities_totalview_packet_count_v20a };

/* Parse tree of the selected version */
static const nsmequities_totalview_packet_parse *
nsmequities_totalview_packet_parse_for(int version)
{
    switch (version) {
    case NSMEQUITIES_TOTALVIEW_VERSION_5_0_2026:
        return &nsmequities_totalview_packet_parse_v502026;
    case NSMEQUITIES_TOTALVIEW_VERSION_5_0_2023:
        return &nsmequities_totalview_packet_parse_v502023;
    case NSMEQUITIES_TOTALVIEW_VERSION_5_0_2022:
        return &nsmequities_totalview_packet_parse_v502022;
    case NSMEQUITIES_TOTALVIEW_VERSION_5_0_2018:
        return &nsmequities_totalview_packet_parse_v502018;
    case NSMEQUITIES_TOTALVIEW_VERSION_5_0_2017:
        return &nsmequities_totalview_packet_parse_v502017;
    case NSMEQUITIES_TOTALVIEW_VERSION_4_1:
        return &nsmequities_totalview_packet_parse_v41;
    case NSMEQUITIES_TOTALVIEW_VERSION_3_2:
        return &nsmequities_totalview_packet_parse_v32;
    case NSMEQUITIES_TOTALVIEW_VERSION_4_0:
        return &nsmequities_totalview_packet_parse_v40;
    case NSMEQUITIES_TOTALVIEW_VERSION_3_1:
        return &nsmequities_totalview_packet_parse_v31;
    case NSMEQUITIES_TOTALVIEW_VERSION_3_1_f:
        return &nsmequities_totalview_packet_parse_v31f;
    case NSMEQUITIES_TOTALVIEW_VERSION_4_0_f:
        return &nsmequities_totalview_packet_parse_v40f;
    case NSMEQUITIES_TOTALVIEW_VERSION_3_0:
        return &nsmequities_totalview_packet_parse_v30;
    case NSMEQUITIES_TOTALVIEW_VERSION_2_0_a:
        return &nsmequities_totalview_packet_parse_v20a;
    case NSMEQUITIES_TOTALVIEW_VERSION_2_0:
        return &nsmequities_totalview_packet_parse_v20;
    default:
        return &nsmequities_totalview_packet_parse_v52;
    }
}

/* Is the port the acceptor's, by preference or by the declared ports? */
static bool
nsmequities_totalview_acceptor_port(uint32_t port)
{
    return port != 0 && (port == nsmequities_totalview_pref_acceptor_port || port == 18070 || port == 26400 || port == 26477 || port == 18170 || port == 36987);
}

/* Connection role of the frame's sender */
static int
nsmequities_totalview_role(packet_info *pinfo)
{
    if (nsmequities_totalview_pref_assume_role != NSMEQUITIES_TOTALVIEW_ROLE_RESOLVE) {
        return nsmequities_totalview_pref_assume_role;
    }

    if (nsmequities_totalview_acceptor_port(pinfo->destport)) {
        return NSMEQUITIES_TOTALVIEW_ROLE_INITIATOR;
    }

    if (nsmequities_totalview_acceptor_port(pinfo->srcport)) {
        return NSMEQUITIES_TOTALVIEW_ROLE_ACCEPTOR;
    }

    nsmequities_totalview_conversation *session = nsmequities_totalview_conversation_of(pinfo);

    bool first = pinfo->srcport == session->port
        && addresses_equal(&pinfo->src, &session->initiator);

    if (session->swapped) {
        first = !first;
    }

    if (first) {
        return NSMEQUITIES_TOTALVIEW_ROLE_INITIATOR;
    }

    return NSMEQUITIES_TOTALVIEW_ROLE_ACCEPTOR;
}

/* Swap the resolved sides of the frame's conversation */
static void
nsmequities_totalview_swap(packet_info *pinfo)
{
    nsmequities_totalview_conversation *session = nsmequities_totalview_conversation_of(pinfo);

    session->swapped = !session->swapped;
}

/* NsmEquities TotalView message size adjusts the declared length */
#define NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_MESSAGE_ADJUSTMENT 2

/* One length prefixed message, returns the consumed size */
static unsigned
dissect_nsmequities_totalview_client_packet_message(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const nsmequities_totalview_client_packet_parse *parse)
{
    uint32_t packet_length = tvb_get_ntohs(tvb, offset);
    uint32_t client_packet_type = tvb_get_uint8(tvb, offset + 2);

    const char *name = val_to_str(pinfo->pool, client_packet_type, parse->messages, "Unknown (%u)");

    proto_tree *message = tree;

    if (nsmequities_totalview_client_packet_show(client_packet_type)) {
        message = proto_tree_add_subtree_format(tree, tvb, offset, packet_length + NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_MESSAGE_ADJUSTMENT, ett_nsmequities_totalview_message, NULL, "%s ('%c')", name, (char)client_packet_type);
    }

    unsigned position = offset;

    position = dissect_nsmequities_totalview_client_packet_header(tvb, pinfo, message, position);

    /* What reads to the end of the message needs a buffer ending there */
    tvbuff_t *bounded = tvb_new_subset_length(tvb, 0, offset + packet_length + NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_MESSAGE_ADJUSTMENT);

    position = parse->dissect(bounded, pinfo, message, position, client_packet_type);

    /* The parsed fields must account for the declared length exactly */
    if (position != offset + packet_length + NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_MESSAGE_ADJUSTMENT) {
        expert_add_info(pinfo, message, &ei_nsmequities_totalview_length);
    }

    /* A message of no length would be read again from the same place: the packet ends here */
    if (packet_length + NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_MESSAGE_ADJUSTMENT == 0) {
        return tvb_reported_length(tvb) - offset;
    }

    return packet_length + NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_MESSAGE_ADJUSTMENT;
}

/* Framed messages to the end of the stream, a partial
   frame asks the transport for its remaining bytes */
static unsigned
dissect_nsmequities_totalview_client_packet_messages(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const nsmequities_totalview_client_packet_parse *parse)
{
    uint32_t messages = 0;

    while (offset < tvb_reported_length(tvb)) {
        unsigned remaining = tvb_reported_length(tvb) - offset;

        if (remaining < 2) {
            pinfo->desegment_offset = (int)offset;
            pinfo->desegment_len = DESEGMENT_ONE_MORE_SEGMENT;
            if (messages > 0) { col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u ITCH %s", messages, plurality(messages, "Message", "Messages")); }
            return tvb_captured_length(tvb);
        }

        unsigned frame = tvb_get_ntohs(tvb, offset) + NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_MESSAGE_ADJUSTMENT;

        if (frame < 2) {
            break;
        }

        if (remaining < frame) {
            pinfo->desegment_offset = (int)offset;
            pinfo->desegment_len = frame - remaining;
            if (messages > 0) { col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u ITCH %s", messages, plurality(messages, "Message", "Messages")); }
            return tvb_captured_length(tvb);
        }

        offset += dissect_nsmequities_totalview_client_packet_message(tvb, pinfo, tree, offset, parse);
        messages++;
    }

    col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u ITCH %s", messages, plurality(messages, "Message", "Messages"));

    return offset;
}

/* Client Packet: header then counted messages */
static int
dissect_nsmequities_totalview_client_packet(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    col_set_str(pinfo->cinfo, COL_PROTOCOL, "NSMEQUITIES/TOTALVIEW");
    col_clear(pinfo->cinfo, COL_INFO);

    proto_item *item = proto_tree_add_item(tree, proto_nsmequities_totalview, tvb, 0, -1, ENC_NA);
    proto_tree *packet = proto_item_add_subtree(item, ett_nsmequities_totalview);

    nsmequities_totalview_anchor_begin(pinfo);

    const nsmequities_totalview_endpoint *endpoint = nsmequities_totalview_endpoint_of(pinfo);

    proto_item_append_text(item, ", Client");
    col_append_sep_str(pinfo->cinfo, COL_INFO, ", ", "Client");

    uint64_t seconds = (uint64_t)pinfo->abs_ts.secs;
    int version = nsmequities_totalview_version(seconds);

    proto_item_append_text(item, " %s", nsmequities_totalview_version_name(version));

    if (endpoint != NULL) {
        proto_item_append_text(item, ", %s", endpoint->name);
    }

    const nsmequities_totalview_client_packet_parse *parse = nsmequities_totalview_client_packet_parse_for(version);
    unsigned position = 0;

    position = dissect_nsmequities_totalview_client_packet_messages(tvb, pinfo, packet, position, parse);

    return (int)position;
}

/* NsmEquities TotalView message size adjusts the declared length */
#define NSMEQUITIES_TOTALVIEW_SERVER_PACKET_MESSAGE_ADJUSTMENT 2

/* One length prefixed message, returns the consumed size */
static unsigned
dissect_nsmequities_totalview_server_packet_message(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const nsmequities_totalview_server_packet_parse *parse)
{
    uint32_t packet_length = tvb_get_ntohs(tvb, offset);
    uint32_t server_packet_type = tvb_get_uint8(tvb, offset + 2);

    const char *name = val_to_str(pinfo->pool, server_packet_type, parse->messages, "Unknown (%u)");

    proto_tree *message = tree;

    if (nsmequities_totalview_server_packet_show(server_packet_type)) {
        message = proto_tree_add_subtree_format(tree, tvb, offset, packet_length + NSMEQUITIES_TOTALVIEW_SERVER_PACKET_MESSAGE_ADJUSTMENT, ett_nsmequities_totalview_message, NULL, "%s ('%c')", name, (char)server_packet_type);
    }

    unsigned position = offset;

    position = dissect_nsmequities_totalview_server_packet_header(tvb, pinfo, message, position);

    /* What reads to the end of the message needs a buffer ending there */
    tvbuff_t *bounded = tvb_new_subset_length(tvb, 0, offset + packet_length + NSMEQUITIES_TOTALVIEW_SERVER_PACKET_MESSAGE_ADJUSTMENT);

    position = parse->dissect(bounded, pinfo, message, position, server_packet_type);

    /* The parsed fields must account for the declared length exactly */
    if (position != offset + packet_length + NSMEQUITIES_TOTALVIEW_SERVER_PACKET_MESSAGE_ADJUSTMENT) {
        expert_add_info(pinfo, message, &ei_nsmequities_totalview_length);
    }

    /* A message of no length would be read again from the same place: the packet ends here */
    if (packet_length + NSMEQUITIES_TOTALVIEW_SERVER_PACKET_MESSAGE_ADJUSTMENT == 0) {
        return tvb_reported_length(tvb) - offset;
    }

    return packet_length + NSMEQUITIES_TOTALVIEW_SERVER_PACKET_MESSAGE_ADJUSTMENT;
}

/* Framed messages to the end of the stream, a partial
   frame asks the transport for its remaining bytes */
static unsigned
dissect_nsmequities_totalview_server_packet_messages(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const nsmequities_totalview_server_packet_parse *parse)
{
    uint32_t messages = 0;

    while (offset < tvb_reported_length(tvb)) {
        unsigned remaining = tvb_reported_length(tvb) - offset;

        if (remaining < 2) {
            pinfo->desegment_offset = (int)offset;
            pinfo->desegment_len = DESEGMENT_ONE_MORE_SEGMENT;
            if (messages > 0) { col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u ITCH %s", messages, plurality(messages, "Message", "Messages")); }
            return tvb_captured_length(tvb);
        }

        unsigned frame = tvb_get_ntohs(tvb, offset) + NSMEQUITIES_TOTALVIEW_SERVER_PACKET_MESSAGE_ADJUSTMENT;

        if (frame < 2) {
            break;
        }

        if (remaining < frame) {
            pinfo->desegment_offset = (int)offset;
            pinfo->desegment_len = frame - remaining;
            if (messages > 0) { col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u ITCH %s", messages, plurality(messages, "Message", "Messages")); }
            return tvb_captured_length(tvb);
        }

        offset += dissect_nsmequities_totalview_server_packet_message(tvb, pinfo, tree, offset, parse);
        messages++;
    }

    col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u ITCH %s", messages, plurality(messages, "Message", "Messages"));

    return offset;
}

/* Server Packet: header then counted messages */
static int
dissect_nsmequities_totalview_server_packet(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    col_set_str(pinfo->cinfo, COL_PROTOCOL, "NSMEQUITIES/TOTALVIEW");
    col_clear(pinfo->cinfo, COL_INFO);

    proto_item *item = proto_tree_add_item(tree, proto_nsmequities_totalview, tvb, 0, -1, ENC_NA);
    proto_tree *packet = proto_item_add_subtree(item, ett_nsmequities_totalview);

    nsmequities_totalview_anchor_begin(pinfo);

    const nsmequities_totalview_endpoint *endpoint = nsmequities_totalview_endpoint_of(pinfo);

    proto_item_append_text(item, ", Server");
    col_append_sep_str(pinfo->cinfo, COL_INFO, ", ", "Server");

    uint64_t seconds = (uint64_t)pinfo->abs_ts.secs;
    int version = nsmequities_totalview_version(seconds);

    proto_item_append_text(item, " %s", nsmequities_totalview_version_name(version));

    if (endpoint != NULL) {
        proto_item_append_text(item, ", %s", endpoint->name);
    }

    const nsmequities_totalview_server_packet_parse *parse = nsmequities_totalview_server_packet_parse_for(version);
    unsigned position = 0;

    position = dissect_nsmequities_totalview_server_packet_messages(tvb, pinfo, packet, position, parse);

    return (int)position;
}

/* Packet Header */
static unsigned
dissect_nsmequities_totalview_packet_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_tree *header = proto_tree_add_subtree(tree, tvb, offset, NSMEQUITIES_TOTALVIEW_PACKET_HEADER_SIZE,
        ett_nsmequities_totalview_header, NULL, "Packet Header");

    offset = parse_nsmequities_totalview_session(tvb, pinfo, header, offset);
    offset = parse_nsmequities_totalview_sequence_number(tvb, pinfo, header, offset);
    offset = parse_nsmequities_totalview_message_count(tvb, pinfo, header, offset);

    return offset;
}

/* Packet Header */
static unsigned
dissect_nsmequities_totalview_packet_header_v502026(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_tree *header = proto_tree_add_subtree(tree, tvb, offset, 20,
        ett_nsmequities_totalview_header, NULL, "Packet Header");

    offset = parse_nsmequities_totalview_session(tvb, pinfo, header, offset);
    offset = parse_nsmequities_totalview_sequence_number(tvb, pinfo, header, offset);
    offset = parse_nsmequities_totalview_message_count(tvb, pinfo, header, offset);

    return offset;
}

/* Packet Header */
static unsigned
dissect_nsmequities_totalview_packet_header_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_tree *header = proto_tree_add_subtree(tree, tvb, offset, 16,
        ett_nsmequities_totalview_header, NULL, "Packet Header");

    offset = parse_nsmequities_totalview_session_v30(tvb, pinfo, header, offset);
    offset = parse_nsmequities_totalview_sequence_number_v30(tvb, pinfo, header, offset);
    offset = parse_nsmequities_totalview_message_count_v30(tvb, pinfo, header, offset);

    return offset;
}

/* Packet Header */
static unsigned
dissect_nsmequities_totalview_packet_header_v20a(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset)
{
    proto_tree *header = proto_tree_add_subtree(tree, tvb, offset, 16,
        ett_nsmequities_totalview_header, NULL, "Packet Header");

    offset = parse_nsmequities_totalview_session_v30(tvb, pinfo, header, offset);
    offset = parse_nsmequities_totalview_sequence_number_v30(tvb, pinfo, header, offset);
    offset = parse_nsmequities_totalview_message_count_v30(tvb, pinfo, header, offset);

    return offset;
}

/* Messages the packet declares, as Packet states it */
static uint32_t
dissect_nsmequities_totalview_packet_count(tvbuff_t *tvb)
{
    return tvb_get_ntohs(tvb, 18);
}

/* Messages the packet declares, as Packet states it */
static uint32_t
dissect_nsmequities_totalview_packet_count_v502026(tvbuff_t *tvb)
{
    return tvb_get_ntohs(tvb, 18);
}

/* Messages the packet declares, as Packet states it */
static uint32_t
dissect_nsmequities_totalview_packet_count_v30(tvbuff_t *tvb)
{
    return tvb_get_letohs(tvb, 14);
}

/* Messages the packet declares, as Packet states it */
static uint32_t
dissect_nsmequities_totalview_packet_count_v20a(tvbuff_t *tvb)
{
    return tvb_get_letohs(tvb, 14);
}

/* NsmEquities TotalView message size adjusts the declared length */
#define NSMEQUITIES_TOTALVIEW_PACKET_MESSAGE_ADJUSTMENT 2

/* One length prefixed message, returns the consumed size */
static unsigned
dissect_nsmequities_totalview_packet_message(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const nsmequities_totalview_packet_parse *parse)
{
    uint32_t message_length = tvb_get_ntohs(tvb, offset);
    uint32_t message_type = tvb_get_uint8(tvb, offset + 3);

    const char *name = val_to_str(pinfo->pool, message_type, parse->messages, "Unknown (%u)");

    proto_tree *message = tree;

    if (nsmequities_totalview_packet_show(message_type)) {
        message = proto_tree_add_subtree(tree, tvb, offset, message_length + NSMEQUITIES_TOTALVIEW_PACKET_MESSAGE_ADJUSTMENT, ett_nsmequities_totalview_message, NULL, name);
    }

    unsigned position = offset;

    position = dissect_nsmequities_totalview_message_header(tvb, pinfo, message, position);

    position = parse->dissect(tvb, pinfo, message, position, message_type);

    /* The parsed fields must account for the declared length exactly */
    if (position != offset + message_length + NSMEQUITIES_TOTALVIEW_PACKET_MESSAGE_ADJUSTMENT) {
        expert_add_info(pinfo, message, &ei_nsmequities_totalview_length);
    }

    /* A message of no length would be read again from the same place: the packet ends here */
    if (message_length + NSMEQUITIES_TOTALVIEW_PACKET_MESSAGE_ADJUSTMENT == 0) {
        return tvb_reported_length(tvb) - offset;
    }

    return message_length + NSMEQUITIES_TOTALVIEW_PACKET_MESSAGE_ADJUSTMENT;
}

/* NsmEquities TotalView message size adjusts the declared length */
#define NSMEQUITIES_TOTALVIEW_PACKET_MESSAGE_ADJUSTMENT 2

/* One length prefixed message, returns the consumed size */
static unsigned
dissect_nsmequities_totalview_packet_message_v502026(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const nsmequities_totalview_packet_parse *parse)
{
    uint32_t message_length = tvb_get_ntohs(tvb, offset);
    uint32_t message_type = tvb_get_uint8(tvb, offset + 2);

    const char *name = val_to_str(pinfo->pool, message_type, parse->messages, "Unknown (%u)");

    proto_tree *message = tree;

    if (nsmequities_totalview_packet_show(message_type)) {
        message = proto_tree_add_subtree(tree, tvb, offset, message_length + NSMEQUITIES_TOTALVIEW_PACKET_MESSAGE_ADJUSTMENT, ett_nsmequities_totalview_message, NULL, name);
    }

    unsigned position = offset;

    position = dissect_nsmequities_totalview_message_header_v502026(tvb, pinfo, message, position);

    position = parse->dissect(tvb, pinfo, message, position, message_type);

    /* The parsed fields must account for the declared length exactly */
    if (position != offset + message_length + NSMEQUITIES_TOTALVIEW_PACKET_MESSAGE_ADJUSTMENT) {
        expert_add_info(pinfo, message, &ei_nsmequities_totalview_length);
    }

    /* A message of no length would be read again from the same place: the packet ends here */
    if (message_length + NSMEQUITIES_TOTALVIEW_PACKET_MESSAGE_ADJUSTMENT == 0) {
        return tvb_reported_length(tvb) - offset;
    }

    return message_length + NSMEQUITIES_TOTALVIEW_PACKET_MESSAGE_ADJUSTMENT;
}

/* NsmEquities TotalView message size adjusts the declared length */
#define NSMEQUITIES_TOTALVIEW_PACKET_MESSAGE_ADJUSTMENT 2

/* One length prefixed message, returns the consumed size */
static unsigned
dissect_nsmequities_totalview_packet_message_v30(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const nsmequities_totalview_packet_parse *parse)
{
    uint32_t message_length = tvb_get_letohs(tvb, offset);

    /* End Of Session: Mold Udp end of session */
    if (message_length == NSMEQUITIES_TOTALVIEW_MESSAGE_LENGTH_V30_END_OF_SESSION) {
        proto_tree *message = proto_tree_add_subtree(tree, tvb, offset, message_length + NSMEQUITIES_TOTALVIEW_PACKET_MESSAGE_ADJUSTMENT, ett_nsmequities_totalview_message, NULL, "End Of Session");
        unsigned position = offset;

        position = parse_nsmequities_totalview_message_length_v30(tvb, pinfo, message, position);

        col_append_sep_str(pinfo->cinfo, COL_INFO, ", ", "End Of Session");

        /* The session ends here: nothing in the packet may follow it */
        if (position != tvb_reported_length(tvb)) {
            expert_add_info(pinfo, message, &ei_nsmequities_totalview_length);
        }

        return (unsigned)tvb_reported_length_remaining(tvb, offset);
    }

    uint32_t message_type = tvb_get_uint8(tvb, offset + 2);

    const char *name = val_to_str(pinfo->pool, message_type, parse->messages, "Unknown (%u)");

    proto_tree *message = tree;

    if (nsmequities_totalview_packet_show(message_type)) {
        message = proto_tree_add_subtree(tree, tvb, offset, message_length + NSMEQUITIES_TOTALVIEW_PACKET_MESSAGE_ADJUSTMENT, ett_nsmequities_totalview_message, NULL, name);
    }

    unsigned position = offset;

    position = parse_nsmequities_totalview_message_length_v30(tvb, pinfo, message, position);
    position = dissect_nsmequities_totalview_message_header_v30(tvb, pinfo, message, position);

    position = parse->dissect(tvb, pinfo, message, position, message_type);

    /* The parsed fields must account for the declared length exactly */
    if (position != offset + message_length + NSMEQUITIES_TOTALVIEW_PACKET_MESSAGE_ADJUSTMENT) {
        expert_add_info(pinfo, message, &ei_nsmequities_totalview_length);
    }

    /* A message of no length would be read again from the same place: the packet ends here */
    if (message_length + NSMEQUITIES_TOTALVIEW_PACKET_MESSAGE_ADJUSTMENT == 0) {
        return tvb_reported_length(tvb) - offset;
    }

    return message_length + NSMEQUITIES_TOTALVIEW_PACKET_MESSAGE_ADJUSTMENT;
}

/* NsmEquities TotalView message size adjusts the declared length */
#define NSMEQUITIES_TOTALVIEW_PACKET_MESSAGE_ADJUSTMENT 2

/* One length prefixed message, returns the consumed size */
static unsigned
dissect_nsmequities_totalview_packet_message_v20a(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, const nsmequities_totalview_packet_parse *parse)
{
    uint32_t message_length = tvb_get_letohs(tvb, offset);

    /* End Of Session: Mold Udp end of session */
    if (message_length == NSMEQUITIES_TOTALVIEW_MESSAGE_LENGTH_V30_END_OF_SESSION) {
        proto_tree *message = proto_tree_add_subtree(tree, tvb, offset, message_length + NSMEQUITIES_TOTALVIEW_PACKET_MESSAGE_ADJUSTMENT, ett_nsmequities_totalview_message, NULL, "End Of Session");
        unsigned position = offset;

        position = parse_nsmequities_totalview_message_length_v30(tvb, pinfo, message, position);

        col_append_sep_str(pinfo->cinfo, COL_INFO, ", ", "End Of Session");

        /* The session ends here: nothing in the packet may follow it */
        if (position != tvb_reported_length(tvb)) {
            expert_add_info(pinfo, message, &ei_nsmequities_totalview_length);
        }

        return (unsigned)tvb_reported_length_remaining(tvb, offset);
    }

    uint32_t message_type = tvb_get_uint8(tvb, offset + 10);

    const char *name = val_to_str(pinfo->pool, message_type, parse->messages, "Unknown (%u)");

    proto_tree *message = tree;

    if (nsmequities_totalview_packet_show(message_type)) {
        message = proto_tree_add_subtree(tree, tvb, offset, message_length + NSMEQUITIES_TOTALVIEW_PACKET_MESSAGE_ADJUSTMENT, ett_nsmequities_totalview_message, NULL, name);
    }

    unsigned position = offset;

    position = parse_nsmequities_totalview_message_length_v30(tvb, pinfo, message, position);
    position = dissect_nsmequities_totalview_message_header_v20a(tvb, pinfo, message, position);

    position = parse->dissect(tvb, pinfo, message, position, message_type);

    /* The parsed fields must account for the declared length exactly */
    if (position != offset + message_length + NSMEQUITIES_TOTALVIEW_PACKET_MESSAGE_ADJUSTMENT) {
        expert_add_info(pinfo, message, &ei_nsmequities_totalview_length);
    }

    /* A message of no length would be read again from the same place: the packet ends here */
    if (message_length + NSMEQUITIES_TOTALVIEW_PACKET_MESSAGE_ADJUSTMENT == 0) {
        return tvb_reported_length(tvb) - offset;
    }

    return message_length + NSMEQUITIES_TOTALVIEW_PACKET_MESSAGE_ADJUSTMENT;
}

/* Counted messages, returns the position after the last message */
static unsigned
dissect_nsmequities_totalview_packet_messages(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, uint32_t count, const nsmequities_totalview_packet_parse *parse)
{
    for (uint32_t index = 0; index < count && offset < tvb_reported_length(tvb); index++) {
        offset += parse->message(tvb, pinfo, tree, offset, parse);
    }

    return offset;
}

/* Packet: header then counted messages */
static int
dissect_nsmequities_totalview_packet(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    col_set_str(pinfo->cinfo, COL_PROTOCOL, "NSMEQUITIES/TOTALVIEW");
    col_clear(pinfo->cinfo, COL_INFO);

    proto_item *item = proto_tree_add_item(tree, proto_nsmequities_totalview, tvb, 0, -1, ENC_NA);
    proto_tree *packet = proto_item_add_subtree(item, ett_nsmequities_totalview);

    nsmequities_totalview_anchor_begin(pinfo);

    const nsmequities_totalview_endpoint *endpoint = nsmequities_totalview_endpoint_of(pinfo);

    uint64_t seconds = (uint64_t)pinfo->abs_ts.secs;
    int version = nsmequities_totalview_version(seconds);

    proto_item_append_text(item, " %s", nsmequities_totalview_version_name(version));

    if (endpoint != NULL) {
        proto_item_append_text(item, ", %s", endpoint->name);
    }

    const nsmequities_totalview_packet_parse *parse = nsmequities_totalview_packet_parse_for(version);
    uint32_t count = parse->count(tvb);
    unsigned position = parse->header(tvb, pinfo, packet, 0);

    if (count == NSMEQUITIES_TOTALVIEW_MESSAGE_COUNT_HEARTBEAT) {
        col_append_sep_str(pinfo->cinfo, COL_INFO, ", ", "Heartbeat");
        return tvb_captured_length(tvb);
    }

    if (count == NSMEQUITIES_TOTALVIEW_MESSAGE_COUNT_END_OF_SESSION) {
        col_append_sep_str(pinfo->cinfo, COL_INFO, ", ", "End Of Session");
        return tvb_captured_length(tvb);
    }

    col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "%u ITCH %s", count, plurality(count, "Message", "Messages"));

    position = dissect_nsmequities_totalview_packet_messages(tvb, pinfo, packet, position, count, parse);

    return (int)position;
}

static bool nsmequities_totalview_client_packet_heur_fingerprint(tvbuff_t *tvb);
static bool nsmequities_totalview_server_packet_heur_fingerprint(tvbuff_t *tvb);

/* Packet: the side of the transport and the sender's connection role */
static int
dissect_nsmequities_totalview(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    if (pinfo->ptype == PT_TCP) {
        if (nsmequities_totalview_role(pinfo) == NSMEQUITIES_TOTALVIEW_ROLE_INITIATOR) {
            if (!nsmequities_totalview_client_packet_heur_fingerprint(tvb) && nsmequities_totalview_server_packet_heur_fingerprint(tvb)) {
                nsmequities_totalview_swap(pinfo);

                return dissect_nsmequities_totalview_server_packet(tvb, pinfo, tree, data);
            }

            return dissect_nsmequities_totalview_client_packet(tvb, pinfo, tree, data);
        }

        if (!nsmequities_totalview_server_packet_heur_fingerprint(tvb) && nsmequities_totalview_client_packet_heur_fingerprint(tvb)) {
            nsmequities_totalview_swap(pinfo);

            return dissect_nsmequities_totalview_client_packet(tvb, pinfo, tree, data);
        }

        return dissect_nsmequities_totalview_server_packet(tvb, pinfo, tree, data);
    }

    return dissect_nsmequities_totalview_packet(tvb, pinfo, tree, data);
}

/* The fewest bytes any frame of the protocol holds, a header without messages */
#define NSMEQUITIES_TOTALVIEW_MINIMUM_SIZE 1

/* The frame was sent to an endpoint the feed is published on, which
   tells this feed from others sharing the encoding */
static bool
nsmequities_totalview_heur_endpoint(packet_info *pinfo)
{
    return nsmequities_totalview_endpoint_of(pinfo) != NULL;
}

/* The frame must hold a complete header */
static bool
nsmequities_totalview_client_packet_heur_header(tvbuff_t *tvb)
{
    return tvb_captured_length(tvb) >= NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_HEADER_SIZE;
}

/* The first frame's declared length fits the stream */
static bool
nsmequities_totalview_client_packet_heur_frame(tvbuff_t *tvb)
{
    int frame = (int)(tvb_get_ntohs(tvb, 0) + NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_MESSAGE_ADJUSTMENT);

    return frame >= NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_HEADER_SIZE && frame <= (int)tvb_reported_length(tvb);
}

/* Fingerprint of Client Packet: would its message dispatch accept the frame? */
static bool
nsmequities_totalview_client_packet_heur_fingerprint_v52(tvbuff_t *tvb)
{
    if (tvb_captured_length(tvb) < 3) {
        return false;
    }

    uint32_t client_packet_type = tvb_get_uint8(tvb, 2);

    switch (client_packet_type) {
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_DEBUG_PACKET: /* Debug Packet */
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_LOGIN_REQUEST_PACKET: /* Login Request Packet */
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_UNSEQUENCED_DATA_PACKET: /* Unsequenced Data Packet */
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_CLIENT_HEARTBEAT_PACKET: /* Client Heartbeat Packet */
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_LOGOUT_REQUEST_PACKET: /* Logout Request Packet */
        return true;
    }

    return false;
}

/* Fingerprint of Client Packet: would its message dispatch accept the frame? */
static bool
nsmequities_totalview_client_packet_heur_fingerprint_v32(tvbuff_t *tvb)
{
    if (tvb_captured_length(tvb) < 1) {
        return false;
    }

    uint32_t client_packet_type = tvb_get_uint8(tvb, 0);

    switch (client_packet_type) {
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_DEBUG_PACKET: /* Debug Packet */
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_LOGIN_REQUEST_PACKET: /* Login Request Packet */
    case NSMEQUITIES_TOTALVIEW_CLIENT_PACKET_TYPE_UNSEQUENCED_DATA_PACKET: /* Unsequenced Data Packet */
        return true;
    }

    return false;
}

/* Fingerprint of Client Packet: would any framing's message dispatch accept the frame? */
static bool
nsmequities_totalview_client_packet_heur_fingerprint(tvbuff_t *tvb)
{
    return nsmequities_totalview_client_packet_heur_fingerprint_v52(tvb)
        || nsmequities_totalview_client_packet_heur_fingerprint_v32(tvb);
}

/* Does the frame pass every test of Client Packet? */
static bool
nsmequities_totalview_client_packet_heur_accepts(tvbuff_t *tvb, packet_info *pinfo _U_)
{
    if (!nsmequities_totalview_client_packet_heur_header(tvb)) {
        return false;
    }

    if (!nsmequities_totalview_client_packet_heur_frame(tvb)) {
        return false;
    }

    if (!nsmequities_totalview_client_packet_heur_fingerprint(tvb)) {
        return false;
    }

    return true;
}

/* The frame must hold a complete header */
static bool
nsmequities_totalview_server_packet_heur_header(tvbuff_t *tvb)
{
    return tvb_captured_length(tvb) >= NSMEQUITIES_TOTALVIEW_SERVER_PACKET_HEADER_SIZE;
}

/* The first frame's declared length fits the stream */
static bool
nsmequities_totalview_server_packet_heur_frame(tvbuff_t *tvb)
{
    int frame = (int)(tvb_get_ntohs(tvb, 0) + NSMEQUITIES_TOTALVIEW_SERVER_PACKET_MESSAGE_ADJUSTMENT);

    return frame >= NSMEQUITIES_TOTALVIEW_SERVER_PACKET_HEADER_SIZE && frame <= (int)tvb_reported_length(tvb);
}

/* Fingerprint of Server Packet: would its message dispatch accept the frame? */
static bool
nsmequities_totalview_server_packet_heur_fingerprint_v52(tvbuff_t *tvb)
{
    if (tvb_captured_length(tvb) < 3) {
        return false;
    }

    uint32_t server_packet_type = tvb_get_uint8(tvb, 2);

    switch (server_packet_type) {
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET: /* Debug Packet */
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET: /* Login Accepted Packet */
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET: /* Login Rejected Packet */
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET: /* Sequenced Data Packet */
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SERVER_HEARTBEAT_PACKET: /* Server Heartbeat Packet */
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_END_OF_SESSION_PACKET: /* End Of Session Packet */
        return true;
    }

    return false;
}

/* Sequenced Data Packet of Server Packet: the application messages it carries */
static bool
nsmequities_totalview_server_packet_heur_fingerprint_v32_sequenced_data_packet(tvbuff_t *tvb)
{
    if (tvb_captured_length(tvb) < 2) {
        return false;
    }

    uint32_t message_type = tvb_get_uint8(tvb, 1);

    switch (message_type) {
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_TIMESTAMP: /* Seconds Message */
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MILLISECONDS: /* Milliseconds Message */
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_SYSTEM_EVENT: /* System Event Message */
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_DIRECTORY: /* Stock Directory Message */
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_STOCK_TRADING_ACTION: /* Stock Trading Action Message */
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_REG_SHO_SHORT_SALE_PRICE_TEST_RESTRICTED_INDICATOR: /* Reg Sho Short Sale Price Test Restricted Indicator Message */
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_MARKET_PARTICIPANT_POSITION: /* Market Participant Position Message */
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_NO_MPID_ATTRIBUTION: /* Add Order Message */
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ADD_ORDER_WITH_MPID_ATTRIBUTION: /* Add Order With Mpid Message */
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED: /* Order Executed Message */
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_EXECUTED_WITH_PRICE: /* Order Executed With Price Message */
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_CANCEL: /* Order Cancel Message */
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_DELETE: /* Order Delete Message */
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_ORDER_REPLACE: /* Order Replace Message */
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NON_CROSS_TRADE: /* Trade Message */
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_CROSS_TRADE: /* Cross Trade Message */
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_BROKEN_TRADE: /* Broken Trade Message */
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_NET_ORDER_IMBALANCE_INDICATOR: /* Net Order Imbalance Indicator Message */
    case NSMEQUITIES_TOTALVIEW_MESSAGE_TYPE_RETAIL_PRICE_IMPROVEMENT_INDICATOR: /* Retail Price Improvement Indicator Message */
        return true;
    }

    return false;
}

/* Fingerprint of Server Packet: would its message dispatch accept the frame? */
static bool
nsmequities_totalview_server_packet_heur_fingerprint_v32(tvbuff_t *tvb)
{
    if (tvb_captured_length(tvb) < 1) {
        return false;
    }

    uint32_t server_packet_type = tvb_get_uint8(tvb, 0);

    switch (server_packet_type) {
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_DEBUG_PACKET: /* Debug Packet */
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_ACCEPTED_PACKET: /* Login Accepted Packet */
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_LOGIN_REJECTED_PACKET: /* Login Rejected Packet */
        return true;
    case NSMEQUITIES_TOTALVIEW_SERVER_PACKET_TYPE_SEQUENCED_DATA_PACKET: /* Sequenced Data Packet */
        return nsmequities_totalview_server_packet_heur_fingerprint_v32_sequenced_data_packet(tvb);
    }

    return false;
}

/* Fingerprint of Server Packet: would any framing's message dispatch accept the frame? */
static bool
nsmequities_totalview_server_packet_heur_fingerprint(tvbuff_t *tvb)
{
    return nsmequities_totalview_server_packet_heur_fingerprint_v52(tvb)
        || nsmequities_totalview_server_packet_heur_fingerprint_v32(tvb);
}

/* Does the frame pass every test of Server Packet? */
static bool
nsmequities_totalview_server_packet_heur_accepts(tvbuff_t *tvb, packet_info *pinfo _U_)
{
    if (!nsmequities_totalview_server_packet_heur_header(tvb)) {
        return false;
    }

    if (!nsmequities_totalview_server_packet_heur_frame(tvb)) {
        return false;
    }

    if (!nsmequities_totalview_server_packet_heur_fingerprint(tvb)) {
        return false;
    }

    return true;
}

/* The frame must hold a complete header */
static bool
nsmequities_totalview_packet_heur_header(tvbuff_t *tvb)
{
    return tvb_captured_length(tvb) >= NSMEQUITIES_TOTALVIEW_PACKET_HEADER_SIZE;
}

/* Does the frame pass every test of Packet? */
static bool
nsmequities_totalview_packet_heur_accepts(tvbuff_t *tvb, packet_info *pinfo)
{
    if (!nsmequities_totalview_heur_endpoint(pinfo)) {
        return false;
    }

    if (!nsmequities_totalview_packet_heur_header(tvb)) {
        return false;
    }

    return true;
}

/* Recognize the protocol by content, by the side of the sender's
   connection role, the other side may have sent the conversation's first frame */
static bool
dissect_nsmequities_totalview_tcp_heur(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    if (tvb_captured_length(tvb) < NSMEQUITIES_TOTALVIEW_MINIMUM_SIZE) {
        return false;
    }

    bool (*first)(tvbuff_t *, packet_info *) = nsmequities_totalview_client_packet_heur_accepts;
    bool (*second)(tvbuff_t *, packet_info *) = nsmequities_totalview_server_packet_heur_accepts;

    if (nsmequities_totalview_role(pinfo) == NSMEQUITIES_TOTALVIEW_ROLE_ACCEPTOR) {
        first = second;
        second = nsmequities_totalview_client_packet_heur_accepts;
    }

    if (first(tvb, pinfo)) {
        dissect_nsmequities_totalview(tvb, pinfo, tree, data);
        return true;
    }

    nsmequities_totalview_swap(pinfo);

    if (second(tvb, pinfo)) {
        dissect_nsmequities_totalview(tvb, pinfo, tree, data);
        return true;
    }

    nsmequities_totalview_swap(pinfo);

    return false;
}

/* Recognize the protocol by the published endpoint it was sent to */
static bool
dissect_nsmequities_totalview_udp_heur(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    if (tvb_captured_length(tvb) < NSMEQUITIES_TOTALVIEW_MINIMUM_SIZE) {
        return false;
    }

    if (!nsmequities_totalview_packet_heur_accepts(tvb, pinfo)) {
        return false;
    }

    dissect_nsmequities_totalview(tvb, pinfo, tree, data);

    return true;
}

/*
 * NsmEquities TotalView Registration
 */

void
proto_register_nsmequities_totalview(void)
{
    static hf_register_info hf[] = {

        /* Fields */
        { &hf_nsmequities_totalview_accepted_sequence_number,
            { "Accepted Sequence Number",
              "nsmequities.totalview.acceptedsequencenumber",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The sequence number in ASCII of the next Sequenced Message to be sent. Left padded with spaces.",
              HFILL } },
        { &hf_nsmequities_totalview_accepted_sequence_number_v502023,
            { "Accepted Sequence Number",
              "nsmequities.totalview.acceptedsequencenumber",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The sequence number in ASCII of the next Sequenced Message to be sent. Left padded with spaces.",
              HFILL } },
        { &hf_nsmequities_totalview_accepted_sequence_number_v32,
            { "Accepted Sequence Number",
              "nsmequities.totalview.acceptedsequencenumber",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The sequence number in ASCII of the next Sequenced Message to be sent. Left padded with spaces.",
              HFILL } },
        { &hf_nsmequities_totalview_accepted_sequence_number_v30,
            { "Accepted Sequence Number",
              "nsmequities.totalview.acceptedsequencenumber",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The sequence number in ASCII of the next Sequenced Message to be sent. Left padded with spaces.",
              HFILL } },
        { &hf_nsmequities_totalview_accepted_session,
            { "Accepted Session",
              "nsmequities.totalview.acceptedsession",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "The session ID of the session that is now logged into. Left padded with spaces.",
              HFILL } },
        { &hf_nsmequities_totalview_accepted_session_v32,
            { "Accepted Session",
              "nsmequities.totalview.acceptedsession",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "The session ID of the session that is now logged into. Left padded with spaces.",
              HFILL } },
        { &hf_nsmequities_totalview_attribution,
            { "Attribution",
              "nsmequities.totalview.attribution",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Nasdaq market participant identifier associated with the entered order",
              HFILL } },
        { &hf_nsmequities_totalview_auction_collar_extension,
            { "Auction Collar Extension",
              "nsmequities.totalview.auctioncollarextension",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Indicates the number of extensions to the Reopening Auction",
              HFILL } },
        { &hf_nsmequities_totalview_auction_collar_extension_v502026,
            { "Auction Collar Extension",
              "nsmequities.totalview.auctioncollarextension",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Indicates the number of extensions to the Reopening Auction",
              HFILL } },
        { &hf_nsmequities_totalview_auction_collar_reference_price,
            { "Auction Collar Reference Price",
              "nsmequities.totalview.auctioncollarreferenceprice",
              FT_UINT32,
              BASE_CUSTOM,
              CF_FUNC(nsmequities_totalview_format_decimal_4_32_unsigned),
              0x0,
              "Reference price used to set the auction collars",
              HFILL } },
        { &hf_nsmequities_totalview_authenticity,
            { "Authenticity",
              "nsmequities.totalview.authenticity",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_authenticity_vals),
              0x0,
              "Denotes if an issue or quoting participant record is set-up in NASDAQ systems in a live/production, test, or demo state",
              HFILL } },
        { &hf_nsmequities_totalview_breached_level,
            { "Breached Level",
              "nsmequities.totalview.breachedlevel",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_breached_level_vals),
              0x0,
              "Denotes the MWCB Level that was breached",
              HFILL } },
        { &hf_nsmequities_totalview_buy_sell_indicator,
            { "Buy Sell Indicator",
              "nsmequities.totalview.buysellindicator",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_buy_sell_indicator_vals),
              0x0,
              "The type of order being added",
              HFILL } },
        { &hf_nsmequities_totalview_canceled_shares,
            { "Canceled Shares",
              "nsmequities.totalview.canceledshares",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "The number of shares being removed from the display size of the order as the result of a cancellation.",
              HFILL } },
        { &hf_nsmequities_totalview_canceled_shares_v32,
            { "Canceled Shares",
              "nsmequities.totalview.canceledshares",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The number of shares being removed from the display size of the order as the result of a cancellation.",
              HFILL } },
        { &hf_nsmequities_totalview_canceled_shares_v10,
            { "Canceled Shares",
              "nsmequities.totalview.canceledshares",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The number of shares canceled.",
              HFILL } },
        { &hf_nsmequities_totalview_cancelled_shares,
            { "Cancelled Shares",
              "nsmequities.totalview.cancelledshares",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "The number of shares being removed from the display size of the order as the result of a cancellation",
              HFILL } },
        { &hf_nsmequities_totalview_client_packet_type,
            { "Packet Type",
              "nsmequities.totalview.clientpackettype",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_client_packet_type_vals),
              0x0,
              "Code identifying this packet type sent by the client",
              HFILL } },
        { &hf_nsmequities_totalview_contra_broker_code,
            { "Contra Broker Code",
              "nsmequities.totalview.contrabrokercode",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "The four-letter symbol of the firm that executed this order if the executing order was not entered directly on NASDAQ. Blank filled if an NASDAQ subscriber entered the executing order directly on NASDAQ.",
              HFILL } },
        { &hf_nsmequities_totalview_cross_price,
            { "Cross Price",
              "nsmequities.totalview.crossprice",
              FT_UINT32,
              BASE_CUSTOM,
              CF_FUNC(nsmequities_totalview_format_decimal_4_32_unsigned),
              0x0,
              "The price at which the cross occurred",
              HFILL } },
        { &hf_nsmequities_totalview_cross_price_v32,
            { "Cross Price",
              "nsmequities.totalview.crosspricev32",
              FT_DOUBLE,
              BASE_CUSTOM,
              CF_FUNC(nsmequities_totalview_format_decimal_4_32_unsigned),
              0x0,
              "The price at which the cross occurred. Refer to Data Types for field processing notes.",
              HFILL } },
        { &hf_nsmequities_totalview_cross_shares,
            { "Cross Shares",
              "nsmequities.totalview.crossshares",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The number of shares matched in the Nasdaq Cross",
              HFILL } },
        { &hf_nsmequities_totalview_cross_shares_v32,
            { "Cross Shares",
              "nsmequities.totalview.crossshares",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The number of shares matched in the NASDAQ Cross.",
              HFILL } },
        { &hf_nsmequities_totalview_cross_type,
            { "Cross Type",
              "nsmequities.totalview.crosstype",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_cross_type_vals),
              0x0,
              "The Nasdaq cross session for which the message is being generated",
              HFILL } },
        { &hf_nsmequities_totalview_current_reference_price,
            { "Current Reference Price",
              "nsmequities.totalview.currentreferenceprice",
              FT_UINT32,
              BASE_CUSTOM,
              CF_FUNC(nsmequities_totalview_format_decimal_4_32_unsigned),
              0x0,
              "The price at which the NOII shares are being calculated",
              HFILL } },
        { &hf_nsmequities_totalview_current_reference_price_v32,
            { "Current Reference Price",
              "nsmequities.totalview.currentreferencepricev32",
              FT_DOUBLE,
              BASE_CUSTOM,
              CF_FUNC(nsmequities_totalview_format_decimal_4_32_unsigned),
              0x0,
              "The price at which the NOII shares are being calculated.",
              HFILL } },
        { &hf_nsmequities_totalview_debug_text,
            { "Debug Text",
              "nsmequities.totalview.debugtext",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Free form human readable text",
              HFILL } },
        { &hf_nsmequities_totalview_display,
            { "Display",
              "nsmequities.totalview.display",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_display_vals),
              0x0,
              "Indicates the Display code for the order.",
              HFILL } },
        { &hf_nsmequities_totalview_elo_flag,
            { "Elo Flag",
              "nsmequities.totalview.eloflag",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_elo_flag_vals),
              0x0,
              "Indicates whether the security is eligible for ELO",
              HFILL } },
        { &hf_nsmequities_totalview_etp_flag,
            { "Etp Flag",
              "nsmequities.totalview.etpflag",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_etp_flag_vals),
              0x0,
              "Indicates whether the security is an exchange traded product",
              HFILL } },
        { &hf_nsmequities_totalview_etp_leverage_factor,
            { "Etp Leverage Factor",
              "nsmequities.totalview.etpleveragefactor",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Tracks the integral relationship of the ETP to the underlying index",
              HFILL } },
        { &hf_nsmequities_totalview_event_code,
            { "Event Code",
              "nsmequities.totalview.eventcode",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_event_code_vals),
              0x0,
              "System Event Codes",
              HFILL } },
        { &hf_nsmequities_totalview_executed_shares,
            { "Executed Shares",
              "nsmequities.totalview.executedshares",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "The number of shares executed",
              HFILL } },
        { &hf_nsmequities_totalview_executed_shares_v32,
            { "Executed Shares",
              "nsmequities.totalview.executedshares",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The number of shares executed.",
              HFILL } },
        { &hf_nsmequities_totalview_executed_shares_v10,
            { "Executed Shares",
              "nsmequities.totalview.executedshares",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The number of shares executed.",
              HFILL } },
        { &hf_nsmequities_totalview_execution_price,
            { "Execution Price",
              "nsmequities.totalview.executionprice",
              FT_UINT32,
              BASE_CUSTOM,
              CF_FUNC(nsmequities_totalview_format_decimal_4_32_unsigned),
              0x0,
              "The price at which the order execution occurred",
              HFILL } },
        { &hf_nsmequities_totalview_execution_price_v32,
            { "Execution Price",
              "nsmequities.totalview.executionpricev32",
              FT_DOUBLE,
              BASE_CUSTOM,
              CF_FUNC(nsmequities_totalview_format_decimal_4_32_unsigned),
              0x0,
              "The price at which the order execution occurred. Refer to Data Types for field processing notes.",
              HFILL } },
        { &hf_nsmequities_totalview_far_price,
            { "Far Price",
              "nsmequities.totalview.farprice",
              FT_UINT32,
              BASE_CUSTOM,
              CF_FUNC(nsmequities_totalview_format_decimal_4_32_unsigned),
              0x0,
              "A hypothetical auction-clearing price for cross orders only",
              HFILL } },
        { &hf_nsmequities_totalview_far_price_v32,
            { "Far Price",
              "nsmequities.totalview.farpricev32",
              FT_DOUBLE,
              BASE_CUSTOM,
              CF_FUNC(nsmequities_totalview_format_decimal_4_32_unsigned),
              0x0,
              "A hypothetical auction-clearing price for cross orders only.",
              HFILL } },
        { &hf_nsmequities_totalview_financial_status_indicator,
            { "Financial Status Indicator",
              "nsmequities.totalview.financialstatusindicator",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_financial_status_indicator_vals),
              0x0,
              "Indicates when a firm is not in compliance with NASDAQ continued listing requirements",
              HFILL } },
        { &hf_nsmequities_totalview_imbalance_direction,
            { "Imbalance Direction",
              "nsmequities.totalview.imbalancedirection",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_imbalance_direction_vals),
              0x0,
              "The market side of the order imbalance",
              HFILL } },
        { &hf_nsmequities_totalview_imbalance_shares,
            { "Imbalance Shares",
              "nsmequities.totalview.imbalanceshares",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The number of shares not paired at the Current Reference Price",
              HFILL } },
        { &hf_nsmequities_totalview_imbalance_shares_v32,
            { "Imbalance Shares",
              "nsmequities.totalview.imbalanceshares",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The number of shares not paired at the Current Reference Price.",
              HFILL } },
        { &hf_nsmequities_totalview_interest_flag,
            { "Interest Flag",
              "nsmequities.totalview.interestflag",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_interest_flag_vals),
              0x0,
              NULL,
              HFILL } },
        { &hf_nsmequities_totalview_inverse_indicator,
            { "Inverse Indicator",
              "nsmequities.totalview.inverseindicator",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_inverse_indicator_vals),
              0x0,
              "Indicates the directional relationship between the ETP and underlying index. Example: An ETP Leverage Factor of 3 and an Inverse value of 'Y' indicates the ETP will decrease by a value of 3.",
              HFILL } },
        { &hf_nsmequities_totalview_ipo_flag,
            { "Ipo Flag",
              "nsmequities.totalview.ipoflag",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_ipo_flag_vals),
              0x0,
              "Indicates if the NASDAQ security is set up for IPO release",
              HFILL } },
        { &hf_nsmequities_totalview_ipo_price,
            { "Ipo Price",
              "nsmequities.totalview.ipoprice",
              FT_UINT32,
              BASE_CUSTOM,
              CF_FUNC(nsmequities_totalview_format_decimal_4_32_unsigned),
              0x0,
              "Denotes the IPO price to be used for intraday net change calculations",
              HFILL } },
        { &hf_nsmequities_totalview_ipo_quotation_release_qualifier,
            { "Ipo Quotation Release Qualifier",
              "nsmequities.totalview.ipoquotationreleasequalifier",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_ipo_quotation_release_qualifier_vals),
              0x0,
              NULL,
              HFILL } },
        { &hf_nsmequities_totalview_ipo_quotation_release_time,
            { "Ipo Quotation Release Time",
              "nsmequities.totalview.ipoquotationreleasetime",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "Denotes the IPO release time, in seconds since midnight, for quotation to the nearest second",
              HFILL } },
        { &hf_nsmequities_totalview_issue_classification,
            { "Issue Classification",
              "nsmequities.totalview.issueclassification",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_issue_classification_vals),
              0x0,
              "Identifies the security class for the issue as assigned by NASDAQ",
              HFILL } },
        { &hf_nsmequities_totalview_issue_sub_type,
            { "Issue Sub Type",
              "nsmequities.totalview.issuesubtype",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Identifies the security sub-type for the issue as assigned by NASDAQ",
              HFILL } },
        { &hf_nsmequities_totalview_level_1,
            { "Level 1",
              "nsmequities.totalview.level1",
              FT_UINT64,
              BASE_CUSTOM,
              CF_FUNC(nsmequities_totalview_format_decimal_8_64_unsigned),
              0x0,
              "Denotes the MWCB Level 1 Value.",
              HFILL } },
        { &hf_nsmequities_totalview_level_2,
            { "Level 2",
              "nsmequities.totalview.level2",
              FT_UINT64,
              BASE_CUSTOM,
              CF_FUNC(nsmequities_totalview_format_decimal_8_64_unsigned),
              0x0,
              "Denotes the MWCB Level 2 Value.",
              HFILL } },
        { &hf_nsmequities_totalview_level_3,
            { "Level 3",
              "nsmequities.totalview.level3",
              FT_UINT64,
              BASE_CUSTOM,
              CF_FUNC(nsmequities_totalview_format_decimal_8_64_unsigned),
              0x0,
              "Denotes the MWCB Level 3 Value.",
              HFILL } },
        { &hf_nsmequities_totalview_locate_code,
            { "Locate Code",
              "nsmequities.totalview.locatecode",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Locate code identifying the security",
              HFILL } },
        { &hf_nsmequities_totalview_lower_auction_collar_price,
            { "Lower Auction Collar Price",
              "nsmequities.totalview.lowerauctioncollarprice",
              FT_UINT32,
              BASE_CUSTOM,
              CF_FUNC(nsmequities_totalview_format_decimal_4_32_unsigned),
              0x0,
              "Indicates the price of the lower auction collar threshold",
              HFILL } },
        { &hf_nsmequities_totalview_lower_price_range_collar,
            { "Lower Price Range Collar",
              "nsmequities.totalview.lowerpricerangecollar",
              FT_UINT32,
              BASE_CUSTOM,
              CF_FUNC(nsmequities_totalview_format_decimal_4_32_unsigned),
              0x0,
              "Indicates the price of the Lower Auction Collar Threshold",
              HFILL } },
        { &hf_nsmequities_totalview_luld_reference_price_tier,
            { "Luld Reference Price Tier",
              "nsmequities.totalview.luldreferencepricetier",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_luld_reference_price_tier_vals),
              0x0,
              "Indicates which Limit Up / Limit Down price band calculation parameter is to be used for the instrument",
              HFILL } },
        { &hf_nsmequities_totalview_market_category,
            { "Market Category",
              "nsmequities.totalview.marketcategory",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_market_category_vals),
              0x0,
              "Indicates listing market or listing market tier for the issue",
              HFILL } },
        { &hf_nsmequities_totalview_market_code,
            { "Market Code",
              "nsmequities.totalview.marketcode",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_market_code_vals),
              0x0,
              NULL,
              HFILL } },
        { &hf_nsmequities_totalview_market_maker_mode,
            { "Market Maker Mode",
              "nsmequities.totalview.marketmakermode",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_market_maker_mode_vals),
              0x0,
              "Indicates the quoting participant's registration status in relation to SEC Rules 101 and 104 of Regulation M",
              HFILL } },
        { &hf_nsmequities_totalview_market_participant_state,
            { "Market Participant State",
              "nsmequities.totalview.marketparticipantstate",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_market_participant_state_vals),
              0x0,
              "Indicates the market participant's current registration status in the issue",
              HFILL } },
        { &hf_nsmequities_totalview_market_session_indicator,
            { "Market Session Indicator",
              "nsmequities.totalview.marketsessionindicator",
              FT_UINT8,
              BASE_DEC,
              VALS(nsmequities_totalview_market_session_indicator_vals),
              0x0,
              "Indicates the session/market the data originates from",
              HFILL } },
        { &hf_nsmequities_totalview_match_number,
            { "Match Number",
              "nsmequities.totalview.matchnumber",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The Nasdaq generated day-unique Match Number of this execution",
              HFILL } },
        { &hf_nsmequities_totalview_match_number_v32,
            { "Match Number",
              "nsmequities.totalview.matchnumber",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The NASDAQ generated day-unique Match Number of this execution. The match number is also referenced in the Trade Break Message.",
              HFILL } },
        { &hf_nsmequities_totalview_match_number_v30,
            { "Match Number",
              "nsmequities.totalview.matchnumber",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The NASDAQ generated day-unique Match Number of this execution. The match number is also referenced in the Trade Break Message.",
              HFILL } },
        { &hf_nsmequities_totalview_maximum_allowable_price,
            { "Maximum Allowable Price",
              "nsmequities.totalview.maximumallowableprice",
              FT_UINT32,
              BASE_CUSTOM,
              CF_FUNC(nsmequities_totalview_format_decimal_4_32_unsigned),
              0x0,
              "80% above Registration Statement Highest Price",
              HFILL } },
        { &hf_nsmequities_totalview_message_count,
            { "Message Count",
              "nsmequities.totalview.messagecount",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Number of messages to follow this header",
              HFILL } },
        { &hf_nsmequities_totalview_message_count_v30,
            { "Message Count",
              "nsmequities.totalview.messagecount",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Number of messages to follow this header",
              HFILL } },
        { &hf_nsmequities_totalview_message_length,
            { "Message Length",
              "nsmequities.totalview.messagelength",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Length of data message not including this field",
              HFILL } },
        { &hf_nsmequities_totalview_message_length_v30,
            { "Message Length",
              "nsmequities.totalview.messagelength",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Length of data message not including this field",
              HFILL } },
        { &hf_nsmequities_totalview_message_type,
            { "Message Type",
              "nsmequities.totalview.messagetype",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_message_type_vals),
              0x0,
              "Code identifying this message type",
              HFILL } },
        { &hf_nsmequities_totalview_millisecond,
            { "Millisecond",
              "nsmequities.totalview.millisecond",
              FT_RELATIVE_TIME,
              BASE_NONE,
              NULL,
              0x0,
              "Number of milliseconds since last second.",
              HFILL } },
        { &hf_nsmequities_totalview_minimum_allowable_price,
            { "Minimum Allowable Price",
              "nsmequities.totalview.minimumallowableprice",
              FT_UINT32,
              BASE_CUSTOM,
              CF_FUNC(nsmequities_totalview_format_decimal_4_32_unsigned),
              0x0,
              "20% below Registration Statement Lower Price",
              HFILL } },
        { &hf_nsmequities_totalview_mmid,
            { "Mmid",
              "nsmequities.totalview.mmid",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "The MMID of the firm entering the Attributable order. Optional: present only if the Display field is set to \"A\".",
              HFILL } },
        { &hf_nsmequities_totalview_mpid,
            { "Mpid",
              "nsmequities.totalview.mpid",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Denotes the market participant identifier for which the position message is being generated",
              HFILL } },
        { &hf_nsmequities_totalview_nanoseconds,
            { "Nanoseconds",
              "nsmequities.totalview.nanoseconds",
              FT_RELATIVE_TIME,
              BASE_NONE,
              NULL,
              0x0,
              "Nanoseconds portion of the timestamp.",
              HFILL } },
        { &hf_nsmequities_totalview_near_execution_price,
            { "Near Execution Price",
              "nsmequities.totalview.nearexecutionprice",
              FT_UINT32,
              BASE_CUSTOM,
              CF_FUNC(nsmequities_totalview_format_decimal_4_32_unsigned),
              0x0,
              "The current reference price when the DLCR volatility test has successfully passed",
              HFILL } },
        { &hf_nsmequities_totalview_near_execution_time,
            { "Near Execution Time",
              "nsmequities.totalview.nearexecutiontime",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The time at which the Near Execution Price was determined",
              HFILL } },
        { &hf_nsmequities_totalview_near_execution_time_v502026,
            { "Near Execution Time",
              "nsmequities.totalview.nearexecutiontimev502026",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "The time at which the Near Execution Price was determined",
              HFILL } },
        { &hf_nsmequities_totalview_near_price,
            { "Near Price",
              "nsmequities.totalview.nearprice",
              FT_UINT32,
              BASE_CUSTOM,
              CF_FUNC(nsmequities_totalview_format_decimal_4_32_unsigned),
              0x0,
              "A hypothetical auction-clearing price for cross orders as well as continuous orders",
              HFILL } },
        { &hf_nsmequities_totalview_near_price_v32,
            { "Near Price",
              "nsmequities.totalview.nearpricev32",
              FT_DOUBLE,
              BASE_CUSTOM,
              CF_FUNC(nsmequities_totalview_format_decimal_4_32_unsigned),
              0x0,
              "A hypothetical auction-clearing price for cross orders as well as continuous orders.",
              HFILL } },
        { &hf_nsmequities_totalview_new_order_reference_number,
            { "New Order Reference Number",
              "nsmequities.totalview.neworderreferencenumber",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The new reference number for this order at time of replacement",
              HFILL } },
        { &hf_nsmequities_totalview_new_order_reference_number_v32,
            { "New Order Reference Number",
              "nsmequities.totalview.neworderreferencenumber",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The new reference number for this order. Note that new reference numbers mean new time priority, so this order belongs below other orders at the same price in priority.",
              HFILL } },
        { &hf_nsmequities_totalview_open_eligibility_status,
            { "Open Eligibility Status",
              "nsmequities.totalview.openeligibilitystatus",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_open_eligibility_status_vals),
              0x0,
              "Indicates if the security is eligible to be released for trading",
              HFILL } },
        { &hf_nsmequities_totalview_operational_halt_action,
            { "Operational Halt Action",
              "nsmequities.totalview.operationalhaltaction",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_operational_halt_action_vals),
              0x0,
              "Indicates the operational halt action for the security",
              HFILL } },
        { &hf_nsmequities_totalview_order_reference_number,
            { "Order Reference Number",
              "nsmequities.totalview.orderreferencenumber",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The unique reference number assigned to the new order at the time of receipt",
              HFILL } },
        { &hf_nsmequities_totalview_order_reference_number_v32,
            { "Order Reference Number",
              "nsmequities.totalview.orderreferencenumber",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The unique reference number assigned to the new order.",
              HFILL } },
        { &hf_nsmequities_totalview_order_reference_number_v30,
            { "Order Reference Number",
              "nsmequities.totalview.orderreferencenumber",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The unique reference number assigned to the new order. The order reference number is increasing, but not necessarily sequential.",
              HFILL } },
        { &hf_nsmequities_totalview_original_order_reference_number,
            { "Original Order Reference Number",
              "nsmequities.totalview.originalorderreferencenumber",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The original reference number of the order being replaced",
              HFILL } },
        { &hf_nsmequities_totalview_original_order_reference_number_v32,
            { "Original Order Reference Number",
              "nsmequities.totalview.originalorderreferencenumber",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The original reference number of the order being replaced.",
              HFILL } },
        { &hf_nsmequities_totalview_packet_length,
            { "Packet Length",
              "nsmequities.totalview.packetlength",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Length of data message not including this field",
              HFILL } },
        { &hf_nsmequities_totalview_paired_shares,
            { "Paired Shares",
              "nsmequities.totalview.pairedshares",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The total number of shares that are eligible to be matched at the Current Reference Price",
              HFILL } },
        { &hf_nsmequities_totalview_paired_shares_v32,
            { "Paired Shares",
              "nsmequities.totalview.pairedshares",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The total number of shares that are eligible to be matched at the Current Reference Price.",
              HFILL } },
        { &hf_nsmequities_totalview_password,
            { "Password",
              "nsmequities.totalview.password",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Login password",
              HFILL } },
        { &hf_nsmequities_totalview_password_v32,
            { "Password",
              "nsmequities.totalview.password",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Login password",
              HFILL } },
        { &hf_nsmequities_totalview_price,
            { "Price",
              "nsmequities.totalview.price",
              FT_UINT32,
              BASE_CUSTOM,
              CF_FUNC(nsmequities_totalview_format_decimal_4_32_unsigned),
              0x0,
              "The display price of the new order",
              HFILL } },
        { &hf_nsmequities_totalview_price_v32,
            { "Price",
              "nsmequities.totalview.pricev32",
              FT_DOUBLE,
              BASE_CUSTOM,
              CF_FUNC(nsmequities_totalview_format_decimal_4_32_unsigned),
              0x0,
              "The display price of the new order. Refer to Data Types for field processing notes.",
              HFILL } },
        { &hf_nsmequities_totalview_price_v10,
            { "Price",
              "nsmequities.totalview.pricev10",
              FT_DOUBLE,
              BASE_NONE,
              NULL,
              0x0,
              "The limit price of the order. 9 whole number places, a decimal point, and 10 decimal digits.",
              HFILL } },
        { &hf_nsmequities_totalview_price_variation_indicator,
            { "Price Variation Indicator",
              "nsmequities.totalview.pricevariationindicator",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_price_variation_indicator_vals),
              0x0,
              "Indicates the absolute value of the percentage of deviation of the Near Indicative Clearing Price to the nearest Current Reference Price",
              HFILL } },
        { &hf_nsmequities_totalview_primary_market_maker,
            { "Primary Market Maker",
              "nsmequities.totalview.primarymarketmaker",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_primary_market_maker_vals),
              0x0,
              "Indicates if the market participant firm qualifies as a Primary Market Maker in accordance with NASDAQ marketplace rules",
              HFILL } },
        { &hf_nsmequities_totalview_printable,
            { "Printable",
              "nsmequities.totalview.printable",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_printable_vals),
              0x0,
              "Indicates if the execution should be reflected on time and sale displays and volume calculations",
              HFILL } },
        { &hf_nsmequities_totalview_reason,
            { "Reason",
              "nsmequities.totalview.reason",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Trading Action reason.",
              HFILL } },
        { &hf_nsmequities_totalview_reason_code,
            { "Reason Code",
              "nsmequities.totalview.reasoncode",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Trading Action reason",
              HFILL } },
        { &hf_nsmequities_totalview_reg_sho_action,
            { "Reg Sho Action",
              "nsmequities.totalview.regshoaction",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_reg_sho_action_vals),
              0x0,
              "Denotes the Reg SHO Short Sale Price Test Restriction status for the issue at the time of the message dissemination",
              HFILL } },
        { &hf_nsmequities_totalview_reject_reason_code,
            { "Reject Reason Code",
              "nsmequities.totalview.rejectreasoncode",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_reject_reason_code_vals),
              0x0,
              "Login Reject Codes",
              HFILL } },
        { &hf_nsmequities_totalview_requested_sequence_number,
            { "Requested Sequence Number",
              "nsmequities.totalview.requestedsequencenumber",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "Specifies the next sequence number in ASCII the client wants to receive upon connection, or 0 to start receiving the most recently generated message.",
              HFILL } },
        { &hf_nsmequities_totalview_requested_sequence_number_v32,
            { "Requested Sequence Number",
              "nsmequities.totalview.requestedsequencenumber",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "Specifies the next sequence number in ASCII the client wants to receive upon connection, or 0 to start receiving the most recently generated message.",
              HFILL } },
        { &hf_nsmequities_totalview_requested_sequence_number_v30,
            { "Requested Sequence Number",
              "nsmequities.totalview.requestedsequencenumber",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "Specifies the next sequence number in ASCII the client wants to receive upon connection, or 0 to start receiving the most recently generated message.",
              HFILL } },
        { &hf_nsmequities_totalview_requested_session,
            { "Requested Session",
              "nsmequities.totalview.requestedsession",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Specifies the session the client would like to log into, or all blanks to log into the currently active session.",
              HFILL } },
        { &hf_nsmequities_totalview_requested_session_v32,
            { "Requested Session",
              "nsmequities.totalview.requestedsession",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Specifies the session the client would like to log into, or all blanks to log into the currently active session.",
              HFILL } },
        { &hf_nsmequities_totalview_reserved,
            { "Reserved",
              "nsmequities.totalview.reserved",
              FT_BYTES,
              BASE_NONE,
              NULL,
              0x0,
              NULL,
              HFILL } },
        { &hf_nsmequities_totalview_reserved_1,
            { "Reserved 1",
              "nsmequities.totalview.reserved1",
              FT_CHAR,
              BASE_HEX,
              NULL,
              0x0,
              "Reserved.",
              HFILL } },
        { &hf_nsmequities_totalview_round_lot_size,
            { "Round Lot Size",
              "nsmequities.totalview.roundlotsize",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Denotes the number of shares that represent a round lot for the issue",
              HFILL } },
        { &hf_nsmequities_totalview_round_lot_size_v32,
            { "Round Lot Size",
              "nsmequities.totalview.roundlotsize",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "Indicates the number of shares that represent a round lot for the issue.",
              HFILL } },
        { &hf_nsmequities_totalview_round_lots_only,
            { "Round Lots Only",
              "nsmequities.totalview.roundlotsonly",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_round_lots_only_vals),
              0x0,
              "Indicates if Nasdaq system limits order entry for issue",
              HFILL } },
        { &hf_nsmequities_totalview_second,
            { "Second",
              "nsmequities.totalview.second",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "Number of seconds since midnight.",
              HFILL } },
        { &hf_nsmequities_totalview_second_v32,
            { "Second",
              "nsmequities.totalview.second",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "Number of seconds since midnight.",
              HFILL } },
        { &hf_nsmequities_totalview_sequence_number,
            { "Sequence Number",
              "nsmequities.totalview.sequencenumber",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "Sequence number of the first message to follow this header",
              HFILL } },
        { &hf_nsmequities_totalview_sequence_number_v30,
            { "Sequence Number",
              "nsmequities.totalview.sequencenumber",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "Sequence Number of the first message to follow this header",
              HFILL } },
        { &hf_nsmequities_totalview_sequenced_message_type,
            { "Sequenced Message Type",
              "nsmequities.totalview.sequencedmessagetype",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_sequenced_message_type_vals),
              0x0,
              "Value identifying sequenced message type",
              HFILL } },
        { &hf_nsmequities_totalview_server_packet_type,
            { "Packet Type",
              "nsmequities.totalview.serverpackettype",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_server_packet_type_vals),
              0x0,
              "Code identifying this packet type sent by the server",
              HFILL } },
        { &hf_nsmequities_totalview_session,
            { "Session",
              "nsmequities.totalview.session",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Identity of the multicast session",
              HFILL } },
        { &hf_nsmequities_totalview_session_v30,
            { "Session",
              "nsmequities.totalview.session",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Identity of the multicast session the payload relates to",
              HFILL } },
        { &hf_nsmequities_totalview_shares,
            { "Shares",
              "nsmequities.totalview.shares",
              FT_UINT32,
              BASE_DEC,
              NULL,
              0x0,
              "The total number of shares associated with the order being added to the book",
              HFILL } },
        { &hf_nsmequities_totalview_shares_v32,
            { "Shares",
              "nsmequities.totalview.shares",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The total number of shares associated with the order being added to the book.",
              HFILL } },
        { &hf_nsmequities_totalview_shares_v10,
            { "Shares",
              "nsmequities.totalview.shares",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "Total number of shares being added to the book (may be less than the number of shares entered).",
              HFILL } },
        { &hf_nsmequities_totalview_short_sale_threshold_indicator,
            { "Short Sale Threshold Indicator",
              "nsmequities.totalview.shortsalethresholdindicator",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_short_sale_threshold_indicator_vals),
              0x0,
              "Indicates if a security is subject to mandatory close-out of short sales under SEC Rule 203(b)(3).",
              HFILL } },
        { &hf_nsmequities_totalview_side,
            { "Side",
              "nsmequities.totalview.side",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_side_vals),
              0x0,
              "The type of order being added.",
              HFILL } },
        { &hf_nsmequities_totalview_soup_lf,
            { "Soup Lf",
              "nsmequities.totalview.souplf",
              FT_UINT8,
              BASE_DEC,
              VALS(nsmequities_totalview_soup_lf_vals),
              0x0,
              "Terminating line feed character",
              HFILL } },
        { &hf_nsmequities_totalview_stock,
            { "Stock",
              "nsmequities.totalview.stock",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Denotes the security symbol for the issue in the NASDAQ execution system.",
              HFILL } },
        { &hf_nsmequities_totalview_stock_v40,
            { "Stock",
              "nsmequities.totalview.stock",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Denotes the security symbol for the issue in NASDAQ Single Book. Refer to Appendix NASDAQ Single Book stock symbol convention information.",
              HFILL } },
        { &hf_nsmequities_totalview_stock_halted,
            { "Stock Halted",
              "nsmequities.totalview.stockhalted",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_stock_halted_vals),
              0x0,
              "Indicates if the stock symbol is halted on NASDAQ system.",
              HFILL } },
        { &hf_nsmequities_totalview_stock_locate,
            { "Stock Locate",
              "nsmequities.totalview.stocklocate",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Locate Code uniquely assigned to the security symbol for the day",
              HFILL } },
        { &hf_nsmequities_totalview_text,
            { "Text",
              "nsmequities.totalview.text",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Free form human readable text",
              HFILL } },
        { &hf_nsmequities_totalview_timestamp,
            { "Timestamp",
              "nsmequities.totalview.timestamp",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "Nanoseconds since midnight",
              HFILL } },
        { &hf_nsmequities_totalview_timestamp_v20a,
            { "Timestamp",
              "nsmequities.totalview.timestamp",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "Milliseconds past midnight Eastern the message was generated",
              HFILL } },
        { &hf_nsmequities_totalview_timestamp_v10,
            { "Timestamp",
              "nsmequities.totalview.timestamp",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "Hundredths of a second past midnight Eastern the message was generated",
              HFILL } },
        { &hf_nsmequities_totalview_tracking_number,
            { "Tracking Number",
              "nsmequities.totalview.trackingnumber",
              FT_UINT16,
              BASE_DEC,
              NULL,
              0x0,
              "Nasdaq internal tracking number",
              HFILL } },
        { &hf_nsmequities_totalview_trading_state,
            { "Trading State",
              "nsmequities.totalview.tradingstate",
              FT_CHAR,
              BASE_HEX,
              VALS(nsmequities_totalview_trading_state_vals),
              0x0,
              "Indicates the current trading state for the stock",
              HFILL } },
        { &hf_nsmequities_totalview_unsequenced_message,
            { "Unsequenced Message",
              "nsmequities.totalview.unsequencedmessage",
              FT_BYTES,
              BASE_NONE,
              NULL,
              0x0,
              "The unsequenced (client to server) message carried by the packet, opaque bytes unless an application source dispatches it",
              HFILL } },
        { &hf_nsmequities_totalview_unsequenced_message_v32,
            { "Unsequenced Message",
              "nsmequities.totalview.unsequencedmessage",
              FT_BYTES,
              BASE_NONE,
              NULL,
              0x0,
              "Raw unsequenced message bytes",
              HFILL } },
        { &hf_nsmequities_totalview_unsequenced_message_type,
            { "Unsequenced Message Type",
              "nsmequities.totalview.unsequencedmessagetype",
              FT_CHAR,
              BASE_HEX,
              NULL,
              0x0,
              "Value identifying unsequenced message type",
              HFILL } },
        { &hf_nsmequities_totalview_upper_auction_collar_price,
            { "Upper Auction Collar Price",
              "nsmequities.totalview.upperauctioncollarprice",
              FT_UINT32,
              BASE_CUSTOM,
              CF_FUNC(nsmequities_totalview_format_decimal_4_32_unsigned),
              0x0,
              "Indicates the price of the upper auction collar threshold",
              HFILL } },
        { &hf_nsmequities_totalview_upper_price_range_collar,
            { "Upper Price Range Collar",
              "nsmequities.totalview.upperpricerangecollar",
              FT_UINT32,
              BASE_CUSTOM,
              CF_FUNC(nsmequities_totalview_format_decimal_4_32_unsigned),
              0x0,
              "Indicates the price of the Upper Auction Collar Threshold",
              HFILL } },
        { &hf_nsmequities_totalview_username,
            { "Username",
              "nsmequities.totalview.username",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Session username",
              HFILL } },
        { &hf_nsmequities_totalview_username_v32,
            { "Username",
              "nsmequities.totalview.username",
              FT_STRING,
              BASE_NONE,
              NULL,
              0x0,
              "Session username",
              HFILL } },

        /* Generated */
        { &hf_nsmequities_totalview_time_of_day,
            { "Time Of Day",
              "nsmequities.totalview.timeofday",
              FT_RELATIVE_TIME,
              BASE_NONE,
              NULL,
              0x0,
              "Time of day composed from the second the feed established and the count within it",
              HFILL } },

        { &hf_nsmequities_totalview_utc,
            { "Utc",
              "nsmequities.totalview.utc",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_UTC,
              NULL,
              0x0,
              "The instant the time of day names, dated by the frame that carried the message",
              HFILL } },

        { &hf_nsmequities_totalview_local,
            { "Local",
              "nsmequities.totalview.local",
              FT_ABSOLUTE_TIME,
              ABSOLUTE_TIME_LOCAL,
              NULL,
              0x0,
              "The instant the time of day names, in the reader's own timezone",
              HFILL } },

        { &hf_nsmequities_totalview_elapsed_hundredths,
            { "Hundredths",
              "nsmequities.totalview.elapsed.hundredths",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The count since midnight the message states, as the wire carries it",
              HFILL } },

        { &hf_nsmequities_totalview_elapsed_milliseconds,
            { "Milliseconds",
              "nsmequities.totalview.elapsed.milliseconds",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The count since midnight the message states, as the wire carries it",
              HFILL } },

        { &hf_nsmequities_totalview_elapsed_nanoseconds,
            { "Nanoseconds",
              "nsmequities.totalview.elapsed.nanoseconds",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The count since midnight the message states, as the wire carries it",
              HFILL } },

        { &hf_nsmequities_totalview_elapsed_seconds,
            { "Seconds",
              "nsmequities.totalview.elapsed.seconds",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The count since midnight the message states, as the wire carries it",
              HFILL } },

        { &hf_nsmequities_totalview_sequenced_data_packet_sequence_number,
            { "Sequenced Data Packet Sequence Number",
              "nsmequities.totalview.sequenceddatapacketsequencenumber",
              FT_UINT64,
              BASE_DEC,
              NULL,
              0x0,
              "The sequenced message's number, counted on from the first the login accepted",
              HFILL } },
    };

    static int *ett[] = {
        &ett_nsmequities_totalview,
        &ett_nsmequities_totalview_header,
        &ett_nsmequities_totalview_message,
        &ett_nsmequities_totalview_timestamp,
        &ett_nsmequities_totalview_client_packet_header,
        &ett_nsmequities_totalview_server_packet_header,
        &ett_nsmequities_totalview_message_header,
        &ett_nsmequities_totalview_message_header_v502026,
        &ett_nsmequities_totalview_client_packet_header_v32,
        &ett_nsmequities_totalview_server_packet_header_v32,
        &ett_nsmequities_totalview_sequenced_message_header,
        &ett_nsmequities_totalview_message_header_v30,
        &ett_nsmequities_totalview_sequenced_message_header_v20a,
        &ett_nsmequities_totalview_message_header_v20a,
        &ett_nsmequities_totalview_sequenced_message_header_v10,
    };

    static ei_register_info ei[] = {
        { &ei_nsmequities_totalview_length,
            { "nsmequities.totalview.length.invalid",
              PI_MALFORMED,
              PI_ERROR,
              "Message length does not account for the parsed fields",
              EXPFILL } },
    };

    proto_nsmequities_totalview = proto_register_protocol("Nasdaq TotalView Itch", "NSMEQUITIES/TOTALVIEW", "nsmequities.totalview");

    proto_register_field_array(proto_nsmequities_totalview, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    expert_module_t *expert_nsmequities_totalview = expert_register_protocol(proto_nsmequities_totalview);
    expert_register_field_array(expert_nsmequities_totalview, ei, array_length(ei));

    module_t *preferences = prefs_register_protocol(proto_nsmequities_totalview, NULL);

    prefs_register_enum_preference(
        preferences,
        "version",
        "Protocol version",
        "Version used when dissecting, Automatic selects by the packet send time",
        &nsmequities_totalview_pref_version,
        nsmequities_totalview_pref_version_vals,
        false);

    prefs_register_bool_preference(
        preferences,
        "show.headers",
        "Show Headers",
        "Show Headers in the protocol tree",
        &nsmequities_totalview_show_headers);

    prefs_register_bool_preference(
        preferences,
        "show.sessionmessages",
        "Show Session Messages",
        "Show Session Messages in the protocol tree",
        &nsmequities_totalview_show_session_messages);

    prefs_register_bool_preference(
        preferences,
        "show.applicationmessages",
        "Show Application Messages",
        "Show Application Messages in the protocol tree",
        &nsmequities_totalview_show_application_messages);

    prefs_register_bool_preference(
        preferences,
        "show.messages",
        "Show Messages",
        "Show Messages in the protocol tree",
        &nsmequities_totalview_show_messages);

    prefs_register_bool_preference(
        preferences,
        "show.padding",
        "Show Padding",
        "Show padding bytes in the protocol tree",
        &nsmequities_totalview_show_padding);

    prefs_register_uint_preference(
        preferences,
        "decimal.places",
        "Decimal places",
        "Decimal places shown for scaled fields, the default is the full wire precision",
        10,
        &nsmequities_totalview_pref_decimal_places);

    prefs_register_bool_preference(
        preferences,
        "read.ipoquotationreleasetime",
        "Read Ipo Quotation Release Time as a time",
        "Read Ipo Quotation Release Time as a time of day, with the instant it names beneath it. Off states the seconds since midnight the wire carries and nothing else",
        &nsmequities_totalview_pref_read_ipoquotationreleasetime);

    prefs_register_bool_preference(
        preferences,
        "read.millisecond",
        "Read Millisecond as a time",
        "Read Millisecond as a time of day, with the instant it names beneath it. Off states the milliseconds since midnight the wire carries and nothing else",
        &nsmequities_totalview_pref_read_millisecond);

    prefs_register_bool_preference(
        preferences,
        "read.nanoseconds",
        "Read Nanoseconds as a time",
        "Read Nanoseconds as a time of day, with the instant it names beneath it. Off states the nanoseconds since midnight the wire carries and nothing else",
        &nsmequities_totalview_pref_read_nanoseconds);

    prefs_register_bool_preference(
        preferences,
        "read.nearexecutiontime",
        "Read Near Execution Time as a time",
        "Read Near Execution Time as a time of day, with the instant it names beneath it. Off states the nanoseconds since midnight the wire carries and nothing else",
        &nsmequities_totalview_pref_read_nearexecutiontime);

    prefs_register_bool_preference(
        preferences,
        "read.second",
        "Read Second as a time",
        "Read Second as a time of day, with the instant it names beneath it. Off states the seconds since midnight the wire carries and nothing else",
        &nsmequities_totalview_pref_read_second);

    prefs_register_bool_preference(
        preferences,
        "read.timestamp",
        "Read Timestamp as a time",
        "Read Timestamp as a time of day, with the instant it names beneath it. Off states the nanoseconds since midnight the wire carries and nothing else",
        &nsmequities_totalview_pref_read_timestamp);

    prefs_register_enum_preference(
        preferences,
        "role.assume",
        "Assume role",
        "Connection role assumed for every frame, for captures that start mid conversation",
        &nsmequities_totalview_pref_assume_role,
        nsmequities_totalview_assume_role_vals,
        false);

    prefs_register_uint_preference(
        preferences,
        "role.acceptorport",
        "Acceptor port",
        "Port the acceptor listens on, 0 resolves each frame's role from its conversation",
        10,
        &nsmequities_totalview_pref_acceptor_port);

    prefs_register_bool_preference(
        preferences,
        "role.swapsides",
        "Swap sides",
        "The first frame seen of each conversation was the acceptor's, not the initiator's, for captures that start mid conversation. A connect tells the sides without it",
        &nsmequities_totalview_pref_swap_sides);

    prefs_register_bool_preference(
        preferences,
        "show.indexes",
        "Show Indexes",
        "Number the entries of a repeating group in the protocol tree",
        &nsmequities_totalview_pref_show_indexes);

    nsmequities_totalview_handle = register_dissector("nsmequities.totalview", dissect_nsmequities_totalview, proto_nsmequities_totalview);
}

void
proto_reg_handoff_nsmequities_totalview(void)
{
    heur_dissector_add("tcp", dissect_nsmequities_totalview_tcp_heur, "Nasdaq TotalView Itch over TCP",
        "nsmequities_totalview_tcp", proto_nsmequities_totalview, HEURISTIC_ENABLE);
    heur_dissector_add("udp", dissect_nsmequities_totalview_udp_heur, "Nasdaq TotalView Itch over UDP",
        "nsmequities_totalview_udp", proto_nsmequities_totalview, HEURISTIC_ENABLE);

    dissector_add_for_decode_as("tcp.port", nsmequities_totalview_handle);
    dissector_add_for_decode_as("udp.port", nsmequities_totalview_handle);
}
