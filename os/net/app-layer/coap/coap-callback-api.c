/*
 * Copyright (c) 2016, SICS Swedish ICT
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the Institute nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE INSTITUTE AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE INSTITUTE OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 *
 */

/**
 * \file
 *      Callback API for doing CoAP requests
 *      Adapted from the blocking API
 * \author
 *      Joakim Eriksson, joakime@sics.se
 */

/**
 * \addtogroup coap
 * @{
 */

#include "coap-engine.h"
#include "coap-callback-api.h"
#include "coap-transactions.h"
#include "sys/cc.h"
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#ifdef WITH_GROUPCOM
#include "oscore-support/oscore.h"
#include "oscore-support/oscore-context.h"
#endif

#if defined(WITH_OSCORE) && defined(OSCORE_EP_CTX_ASSOCIATION)
/* For OSCORE */
#include "oscore-association.h"
#include "coap-endpoint.h"
#endif /* WITH_OSCORE */

/* Log configuration */
#include "coap-log.h"
#define LOG_MODULE "coap"
#define LOG_LEVEL  LOG_LEVEL_COAP

static void coap_request_callback(void *callback_data, coap_message_t *response);


/*---------------------------------------------------------------------------*/
#ifdef WITH_GROUPCOM
static void
group_oscore_close_exchange(coap_request_state_t *state)
{
  oscore_exchange_t *exchange;

  if(state == NULL || state->request == NULL) {
    return;
  }

  exchange = oscore_get_exchange(
      state->request->token,
      state->request->token_len);

  if(exchange == NULL) {
    return;
  }

  if(exchange->context == NULL ||
     exchange->context->mode != OSCORE_GROUP ||
     exchange->context != state->request->security_context) {
    return;
  }

  oscore_remove_exchange(
      state->request->token,
      state->request->token_len);
}
/*---------------------------------------------------------------------------*/
static uint8_t
group_oscore_bitmap_count(uint32_t bitmap)
{
  uint8_t count = 0;

  while(bitmap != 0) {
    count += (uint8_t)(bitmap & UINT32_C(1));
    bitmap >>= 1;
  }

  return count;
}
/*---------------------------------------------------------------------------*/
static int
group_oscore_configure_collection(
    coap_request_state_t *state)
{
  oscore_ctx_t *context;
  oscore_recipient_ctx_t *recipient;
  uint32_t bitmap = 0;

  if(state == NULL || state->request == NULL) {
    return 0;
  }

  context = state->request->security_context;

  if(context == NULL ||
     context->mode != OSCORE_GROUP) {
    return 0;
  }

  recipient = context->recipient_chain;

  while(recipient != NULL) {

    /*
     * Include only registered recipients with
     * configured verification public keys.
     */
    if(recipient->public_key != NULL) {

      if(recipient->recipient_index >= 32) {
        return 0;
      }

      bitmap |= UINT32_C(1)
                << recipient->recipient_index;
    }

    recipient = recipient->next_recipient;
  }

  if(bitmap == 0) {
    LOG_ERR(
        "GROUP_OSCORE_NO_EXPECTED_RECIPIENTS\n");
    return 0;
  }

  state->group_expected_bitmap = bitmap;
  state->group_received_bitmap = 0;
  state->group_missing_bitmap = bitmap;

  state->group_expected_responses =
      group_oscore_bitmap_count(bitmap);

  state->group_response_count = 0;
  state->group_collection_timed_out = 0;

  LOG_INFO(
      "GROUP_OSCORE_COLLECTION_CONFIGURED,"
      "expected=%u,bitmap=0x%08lx\n",
      (unsigned)state->group_expected_responses,
      (unsigned long)bitmap);

  return 1;
}
/*---------------------------------------------------------------------------*/
static void
group_oscore_finish_collection(
    coap_callback_request_state_t *callback_state,
    uint8_t timed_out)
{
  coap_request_state_t *state =
      &callback_state->state;

  state->group_missing_bitmap =
      state->group_expected_bitmap &
      ~state->group_received_bitmap;

  state->group_response_count =
      group_oscore_bitmap_count(
          state->group_received_bitmap &
          state->group_expected_bitmap);

  state->group_collection_timed_out = timed_out;

  LOG_INFO(
      "GROUP_OSCORE_COLLECTION_FINISHED,"
      "reason=%s,expected=%u,responses=%u,"
      "missing=%u,expected_bitmap=0x%08lx,"
      "received_bitmap=0x%08lx,"
      "missing_bitmap=0x%08lx\n",
      timed_out ? "deadline" : "all_received",
      (unsigned)state->group_expected_responses,
      (unsigned)state->group_response_count,
      (unsigned)group_oscore_bitmap_count(
          state->group_missing_bitmap),
      (unsigned long)state->group_expected_bitmap,
      (unsigned long)state->group_received_bitmap,
      (unsigned long)state->group_missing_bitmap);

  /*
   * On early completion the transaction
   * is still allocated.
   *
   * On timeout it has already been freed.
   */
  if(state->transaction != NULL) {

    coap_clear_transaction(state->transaction);
    state->transaction = NULL;
  }

  group_oscore_close_exchange(state);

  state->group_multicast = 0;
  state->response = NULL;

  if(timed_out && state->group_response_count == 0) {

    state->status =
        COAP_REQUEST_STATUS_TIMEOUT;

  } else {

    state->status =
        COAP_REQUEST_STATUS_FINISHED;
  }

  callback_state->callback(callback_state);
}
#endif /* WITH_GROUPCOM */

/*---------------------------------------------------------------------------*/

static int
progress_request(coap_callback_request_state_t *callback_state) {
  coap_request_state_t *state = &callback_state->state;
  coap_message_t *request = state->request;
  request->mid = coap_get_mid();
  if((state->transaction =
      coap_new_transaction(request->mid, state->remote_endpoint))) {
    state->transaction->callback = coap_request_callback;
    state->transaction->callback_data = state;

    #ifdef WITH_GROUPCOM

    if(state->group_multicast) {

      state->transaction->group_multicast = 1;

      state->transaction->group_expected_bitmap = state->group_expected_bitmap;

      state->transaction->group_token_len =
          request->token_len;

      memcpy(
          state->transaction->group_token,
          request->token,
          request->token_len);

      LOG_INFO(
          "GROUP_OSCORE_MULTICAST_TRANSACTION_READY,"
          "mid=%u,token_len=%u\n",
          (unsigned)state->transaction->mid,
          (unsigned)request->token_len);
    }

    #endif /* WITH_GROUPCOM */

    if(state->block_num > 0) {
      coap_set_header_block2(request, state->block_num, 0,
                             COAP_MAX_CHUNK_SIZE);
    }
    state->transaction->message_len =
      coap_serialize_message(request, state->transaction->message);

    #ifdef WITH_GROUPCOM
    if(state->transaction->message_len == 0 &&
      coap_is_option(request, COAP_OPTION_OSCORE)) {

      LOG_INFO("GROUP OSCORE: request not ready for transmission\n");
      LOG_INFO("GROUP OSCORE: waiting for signing completion\n");

      return 1;
    }
    #endif

    if(state->transaction->message_len == 0) {
      LOG_ERR("CoAP serialization failed\n");
      coap_clear_transaction(state->transaction);
      state->transaction = NULL;
      return 0;
    }

    coap_send_transaction(state->transaction);
    LOG_DBG("Requested #%"PRIu32" (MID %u)\n", state->block_num, request->mid);
    return 1;
  }
  return 0;
}

/*---------------------------------------------------------------------------*/

static void
coap_request_callback(void *callback_data, coap_message_t *response)
{
  coap_callback_request_state_t *callback_state = (coap_callback_request_state_t*)callback_data;
  coap_request_state_t *state = &callback_state->state;

  uint32_t res_block1;

  state->response = response;

  LOG_DBG("request callback\n");

  #ifdef WITH_GROUPCOM

  if(state->group_multicast) {

    oscore_exchange_t *exchange;
    uint32_t mask;
    uint8_t all_received;

    exchange = oscore_get_exchange(
        state->request->token,
        state->request->token_len);

    /*
     * The timeout handler has already
     * released the transaction.
     */
    if(response == NULL) {

      state->transaction = NULL;

      group_oscore_finish_collection(
          callback_state, 1);

      return;
    }

    /*
     * Validate the authenticated response
     * against the original exchange.
     */
    if(exchange == NULL ||
       state->transaction == NULL ||
       !state->transaction->group_collection_started ||
       response->security_context == NULL ||
       response->security_context->mode != OSCORE_GROUP ||
       response->security_context !=
           state->request->security_context ||
       exchange->context != response->security_context ||
       exchange->seq != response->group_exchange_seq ||
       !response->group_recipient_valid ||
       response->type != COAP_TYPE_NON ||
       response->group_recipient_index >= 32) {

      LOG_WARN(
          "GROUP_OSCORE_COLLECTION_RESPONSE_REJECTED\n");

      state->response = NULL;
      return;
    }

    mask = UINT32_C(1)
           << response->group_recipient_index;

    /*
     * The response must have been accepted
     * by the authenticated CoAP engine.
     */
    if((exchange->received_responses & mask) == 0 ||
       (state->group_expected_bitmap & mask) == 0 ||
       (state->group_received_bitmap & mask) != 0) {

      LOG_WARN(
          "GROUP_OSCORE_COLLECTION_UNEXPECTED_RESPONSE\n");

      state->response = NULL;
      return;
    }

    state->group_received_bitmap |= mask;

    state->group_response_count =
        group_oscore_bitmap_count(
            state->group_received_bitmap);

    state->group_missing_bitmap =
        state->group_expected_bitmap &
        ~state->group_received_bitmap;

    all_received =
        (state->group_missing_bitmap == 0);

    LOG_INFO(
        "GROUP_OSCORE_COLLECTION_RESPONSE,"
        "index=%u,count=%u,bitmap=0x%08lx,"
        "missing_bitmap=0x%08lx\n",
        (unsigned)response->group_recipient_index,
        (unsigned)state->group_response_count,
        (unsigned long)state->group_received_bitmap,
        (unsigned long)state->group_missing_bitmap);

    /*
     * Deliver the authenticated response
     * to the application.
     */
    state->status =
        COAP_REQUEST_STATUS_RESPONSE;

    callback_state->callback(callback_state);

    state->response = NULL;

    /*
     * Finish immediately when every
     * expected recipient has responded.
     */
    if(all_received) {

      group_oscore_finish_collection(
          callback_state, 0);
    }

    return;
  }
  #endif /* WITH_GROUPCOM */
  
  if(!state->response) {
    LOG_WARN("Server not responding giving up...\n");

  #ifdef WITH_GROUPCOM
    group_oscore_close_exchange(state);
  #endif

    state->transaction = NULL;
    state->status = COAP_REQUEST_STATUS_TIMEOUT;
    callback_state->callback(callback_state);
    return;
  }

  #ifdef WITH_GROUPCOM
  /*
   * Current experiment: one authenticated response
   * per unicast Group OSCORE request.
   */
  if(state->response->security_context != NULL &&
     state->response->security_context->mode == OSCORE_GROUP &&
     state->request != NULL &&
     state->response->security_context ==
         state->request->security_context &&
     state->response->group_recipient_valid) {

    group_oscore_close_exchange(state);

    state->transaction = NULL;

    state->status = COAP_REQUEST_STATUS_RESPONSE;
    callback_state->callback(callback_state);

    state->status = COAP_REQUEST_STATUS_FINISHED;
    state->response = NULL;
    callback_state->callback(callback_state);

    return;
  }
#endif /* WITH_GROUPCOM */

  /* Got a response */
  coap_get_header_block2(state->response, &state->res_block, &state->more, NULL, NULL);
  coap_get_header_block1(state->response, &res_block1, NULL, NULL, NULL);

  LOG_DBG("Received #%lu%s B1:%lu (%u bytes)\n",
          (unsigned long)state->res_block, (unsigned)state->more ? "+" : "",
          (unsigned long)res_block1,
          state->response->payload_len);

  if(state->res_block == state->block_num) {
    /* Call the callback function as we have more data */
    if(state->more) {
      state->status = COAP_REQUEST_STATUS_MORE;
    } else {
      state->status = COAP_REQUEST_STATUS_RESPONSE;
    }
    callback_state->callback(callback_state);
    /* this is only for counting BLOCK2 blocks.*/
    ++(state->block_num);
  } else {
    LOG_WARN("WRONG BLOCK %"PRIu32"/%"PRIu32"\n", state->res_block, state->block_num);
    ++(state->block_error);
  }

  if(state->more) {
    if((state->block_error) < COAP_MAX_ATTEMPTS) {
      progress_request(callback_state);
    } else {
      /* failure - now we give up and notify the callback */
      state->status = COAP_REQUEST_STATUS_BLOCK_ERROR;
      callback_state->callback(callback_state);
    }
  } else {
    /* No more blocks, finish and notify the callback */
    state->status = COAP_REQUEST_STATUS_FINISHED;
    state->response = NULL;
    callback_state->callback(callback_state);
  }
}

/*---------------------------------------------------------------------------*/

int
coap_send_request(coap_callback_request_state_t *callback_state, coap_endpoint_t *endpoint,
                  coap_message_t *request,
                  void (*callback)(coap_callback_request_state_t *callback_state))
{
  coap_request_state_t *state = &callback_state->state;

#ifdef WITH_GROUPCOM
  /*
   * Do not overwrite an active multicast collection.
   */
  if(state->group_multicast &&
     state->transaction != NULL) {

    LOG_WARN(
        "GROUP_OSCORE_COLLECTION_BUSY\n");

    return 0;
  }
#endif /* WITH_GROUPCOM */

  state->more = 0;
  state->res_block = 0;
  state->block_error = 0;
  state->block_num = 0;
  state->response = NULL;
  state->request = request;
  state->remote_endpoint = endpoint;
  callback_state->callback = callback;

 #ifdef WITH_GROUPCOM
  state->group_multicast = 0;
  state->group_response_count = 0;
  state->group_expected_responses = 0;

  state->group_expected_bitmap = 0;
  state->group_received_bitmap = 0;
  state->group_missing_bitmap = 0;

  state->group_collection_timed_out = 0;
#endif /* WITH_GROUPCOM */

#if defined(WITH_OSCORE) && defined(OSCORE_EP_CTX_ASSOCIATION)
  const char *uri;
  oscore_ctx_t *context = NULL;
  if(coap_get_header_uri_path(request, &uri)){
    context = oscore_get_context_from_ep(endpoint, uri);
    if(context){
      //TODO maybe an if and random token should be added here
      static const uint8_t token[2] = {0xA, 0xA};
      coap_set_token(request, token, sizeof(token));
      coap_set_oscore(request, context);
    }
  } else {
    LOG_WARN("OSCORE: No URI to fetch context from\n");
  }
#endif /* WITH_OSCORE */

#ifdef WITH_GROUPCOM

  /*
   * IPv6 multicast addresses start with 0xff.
   */
  if(endpoint->ipaddr.u8[0] == 0xff) {

    if(request->security_context == NULL ||
       request->security_context->mode != OSCORE_GROUP) {

      LOG_ERR(
          "GROUP_OSCORE_MULTICAST_CONTEXT_REQUIRED\n");

      return 0;
    }

    if(request->type != COAP_TYPE_NON) {

      LOG_ERR(
          "GROUP_OSCORE_MULTICAST_REQUIRES_NON\n");

      return 0;
    }

    if(request->token_len == 0 ||
       request->token_len > COAP_TOKEN_LEN) {

      LOG_ERR(
          "GROUP_OSCORE_MULTICAST_INVALID_TOKEN\n");

      return 0;
    }

    if(oscore_get_exchange(
           request->token,
           request->token_len) != NULL ||
       coap_get_group_transaction_by_token(
           request->token,
           request->token_len) != NULL) {

      LOG_ERR(
          "GROUP_OSCORE_MULTICAST_TOKEN_IN_USE\n");

      return 0;
    }

    if(!group_oscore_configure_collection(state)) {

      LOG_ERR(
          "GROUP_OSCORE_COLLECTION_CONFIGURATION_FAILED\n");

      return 0;
    }

    state->group_multicast = 1;

    LOG_INFO(
        "GROUP_OSCORE_MULTICAST_REQUEST,"
        "token_len=%u\n",
        (unsigned)request->token_len);
  }

#endif /* WITH_GROUPCOM */

  int result = progress_request(callback_state);

  #ifdef WITH_GROUPCOM
    if(result == 0 && state->group_multicast) {

      state->group_multicast = 0;
      state->transaction = NULL;

      LOG_WARN(
          "GROUP_OSCORE_COLLECTION_START_FAILED\n");
    }
  #endif /* WITH_GROUPCOM */

  return result;
}
/*---------------------------------------------------------------------------*/
#ifdef WITH_GROUPCOM
void
coap_client_abort_postcrypto(
    coap_callback_request_state_t *callback_state)
{
  coap_request_state_t *state;

  if(callback_state == NULL) {
    return;
  }

  state = &callback_state->state;

  /*
   * This function is intended for failures
   * before the request has been transmitted.
   */
  if(state->transaction == NULL) {
    return;
  }

  if(state->transaction->group_collection_started) {
    LOG_WARN(
        "GROUP_OSCORE_ABORT_ACTIVE_COLLECTION_REJECTED\n");
    return;
  }

  LOG_ERR(
      "GROUP_OSCORE_POSTCRYPTO_ABORT,mid=%u\n",
      (unsigned)state->transaction->mid);

  coap_clear_transaction(state->transaction);

  state->transaction = NULL;

  group_oscore_close_exchange(state);

  state->group_multicast = 0;
  state->response = NULL;

  state->status = COAP_REQUEST_STATUS_BLOCK_ERROR;

  if(callback_state->callback != NULL) {
    callback_state->callback(callback_state);
  }
}
/*---------------------------------------------------------------------------*/
void
coap_client_send_postcrypto(
    coap_callback_request_state_t *callback_state)
{
  coap_request_state_t *state = &callback_state->state;

  if(state->transaction == NULL || state->request == NULL) {
    LOG_ERR("CLIENT POSTCRYPTO: missing request or transaction\n");
    return;
  }

  size_t len = coap_serialize_postcrypto(
    state->request,
    state->transaction->message
  );

  if(len == 0) {

    LOG_ERR(
        "CLIENT POSTCRYPTO: serialization failed\n");

    coap_client_abort_postcrypto(callback_state);

    return;
  }

  state->transaction->message_len = len;

  LOG_INFO("CLIENT POSTCRYPTO: MID=%u, length=%u\n",
           state->transaction->mid,
           (unsigned)len);

  coap_send_transaction(state->transaction);
}
#endif
/*---------------------------------------------------------------------------*/
/** @} */
