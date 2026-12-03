/*
 * Copyright (c) 2018, SICS, RISE AB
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
 */

/**
 * \file
 *      An implementation of the Object Security for Constrained RESTful Enviornments (Internet-Draft-15) .
 * \author
 *      Martin Gunnarsson  <martin.gunnarsson@ri.se>
 *
 */


#include "oscore-context.h"
#include <stddef.h>
#include "lib/memb.h"
#include "lib/list.h"
#include <string.h>
#include "oscore-crypto.h"
#include "oscore.h"
#include "assert.h"

#include "oscore-nanocbor-helper.h"

#include <stdio.h>

/* Log configuration */
#include "coap-log.h"
#define LOG_MODULE "oscore"
#define LOG_LEVEL LOG_LEVEL_COAP

#ifndef OSCORE_MAX_ID_CONTEXT_LEN
#define OSCORE_MAX_ID_CONTEXT_LEN 3
#endif

#ifdef WITH_GROUPCOM
#ifndef OSCORE_MAX_EXTRA_RECIPIENTS
#define OSCORE_MAX_EXTRA_RECIPIENTS 31
#endif
MEMB(recipient_memb, oscore_recipient_ctx_t, OSCORE_MAX_EXTRA_RECIPIENTS);
#endif

MEMB(exchange_memb, oscore_exchange_t, TOKEN_SEQ_NUM);

LIST(common_context_list);
LIST(exchange_list);

#define INFO_BUFFER_LENGTH ( \
  1 + /* array */ \
  1 + OSCORE_SENDER_ID_MAX_SUPPORTED_LEN + /* bstr, identity maximum length */ \
  1 + OSCORE_MAX_ID_CONTEXT_LEN + /* bstr, id context maximum length */ \
  1 + /* algorithm */ \
  1 + 3 + /* tstr, "Key" or "IV" */ \
  1 /* int, output length */ \
)

void
oscore_ctx_store_init(void)
{
  list_init(common_context_list);
#ifdef WITH_GROUPCOM
  memb_init(&recipient_memb);
#endif
}

static uint8_t
compose_info(
  uint8_t *buffer, uint8_t buffer_len,
  uint8_t alg,
  const uint8_t *id, uint8_t id_len,
  const uint8_t *id_context, uint8_t id_context_len,
  const char* kind,
  uint8_t out_len)
{
  nanocbor_encoder_t enc;
  nanocbor_encoder_init(&enc, buffer, buffer_len);

  NANOCBOR_CHECK(nanocbor_fmt_array(&enc, 5));
  NANOCBOR_CHECK(nanocbor_put_bstr(&enc, id, id_len));

  if(id_context != NULL && id_context_len > 0) {
    NANOCBOR_CHECK(nanocbor_put_bstr(&enc, id_context, id_context_len));
  } else {
    NANOCBOR_CHECK(nanocbor_fmt_null(&enc));
  }

  NANOCBOR_CHECK(nanocbor_fmt_uint(&enc, alg));
  NANOCBOR_CHECK(nanocbor_put_tstr(&enc, kind));
  NANOCBOR_CHECK(nanocbor_fmt_uint(&enc, out_len));

  return nanocbor_encoded_len(&enc);
}

static bool
bytes_equal(const uint8_t *a_ptr, uint8_t a_len, const uint8_t *b_ptr, uint8_t b_len)
{
  return a_len == b_len && memcmp(a_ptr, b_ptr, a_len) == 0;
}

#ifdef WITH_GROUPCOM
void
oscore_derive_ctx(oscore_ctx_t *common_ctx,
  const uint8_t *master_secret, uint8_t master_secret_len,
  const uint8_t *master_salt, uint8_t master_salt_len,
  uint8_t alg,
  const uint8_t *sid, uint8_t sid_len,
  const uint8_t *rid, uint8_t rid_len,
  const uint8_t *id_context, uint8_t id_context_len,
  const uint8_t *gid,
  uint8_t gid_len)
#else
void
oscore_derive_ctx(oscore_ctx_t *common_ctx,
  const uint8_t *master_secret, uint8_t master_secret_len,
  const uint8_t *master_salt, uint8_t master_salt_len,
  uint8_t alg,
  const uint8_t *sid, uint8_t sid_len,
  const uint8_t *rid, uint8_t rid_len,
  const uint8_t *id_context, uint8_t id_context_len)
#endif
{
  uint8_t info_buffer[INFO_BUFFER_LENGTH];
  uint8_t info_len;

  if (id_context_len > OSCORE_MAX_ID_CONTEXT_LEN)
  {
    LOG_WARN("Please decrease OSCORE_MAX_ID_CONTEXT_LEN to be at maximum %" PRIu8 "\n", id_context_len);
  }

  /* sender_key */
  info_len = compose_info(info_buffer, sizeof(info_buffer), alg, sid, sid_len, id_context, id_context_len, "Key", CONTEXT_KEY_LEN);
  assert(info_len > 0);
  hkdf(master_salt, master_salt_len,
       master_secret, master_secret_len,
       info_buffer, info_len,
       common_ctx->sender_context.sender_key, CONTEXT_KEY_LEN);

  /* Receiver key */
  info_len = compose_info(info_buffer, sizeof(info_buffer), alg, rid, rid_len, id_context, id_context_len, "Key", CONTEXT_KEY_LEN);
  assert(info_len > 0);
  hkdf(master_salt, master_salt_len,
       master_secret, master_secret_len,
       info_buffer, info_len,
       common_ctx->recipient_context.recipient_key, CONTEXT_KEY_LEN);

  /* common IV */
  info_len = compose_info(info_buffer, sizeof(info_buffer), alg, NULL, 0, id_context, id_context_len, "IV", CONTEXT_INIT_VECT_LEN);
  assert(info_len > 0);
  hkdf(master_salt, master_salt_len,
       master_secret, master_secret_len,
       info_buffer, info_len,
       common_ctx->common_iv, CONTEXT_INIT_VECT_LEN);

  common_ctx->master_secret = master_secret;
  common_ctx->master_secret_len = master_secret_len;
  common_ctx->alg = alg;

#ifdef WITH_GROUPCOM 
  common_ctx->gid = gid;
  common_ctx->gid_len = gid_len;
  common_ctx->master_salt = master_salt;
  common_ctx->master_salt_len = master_salt_len;
  common_ctx->id_context = id_context;
  common_ctx->id_context_len = id_context_len;
  common_ctx->recipient_context.recipient_index = 0;
  common_ctx->recipient_context.next_recipient = NULL;
  common_ctx->recipient_chain = &common_ctx->recipient_context;
#endif

  common_ctx->sender_context.sender_id = sid;
  common_ctx->sender_context.sender_id_len = sid_len;
  common_ctx->sender_context.seq = 0; /* rfc8613 Section 3.2.2 */

  common_ctx->recipient_context.recipient_id = rid;
  common_ctx->recipient_context.recipient_id_len = rid_len;

  oscore_sliding_window_init(&common_ctx->recipient_context.sliding_window);

  list_add(common_context_list, common_ctx);
}

void
oscore_free_ctx(oscore_ctx_t *ctx)
{
#ifdef WITH_GROUPCOM
  oscore_recipient_ctx_t *recipient = ctx->recipient_context.next_recipient;
  while(recipient != NULL) {
    oscore_recipient_ctx_t *next = recipient->next_recipient;
    memset(recipient, 0, sizeof(*recipient));
    memb_free(&recipient_memb, recipient);
    recipient = next;
  }
#endif
  list_remove(common_context_list, ctx); 
  memset(ctx, 0, sizeof(*ctx));
}

oscore_ctx_t *
oscore_find_ctx_by_rid(const uint8_t *rid, uint8_t rid_len)
{
  oscore_ctx_t *ptr = NULL;
  for(ptr = list_head(common_context_list); ptr != NULL; ptr = list_item_next(ptr)){
    if(bytes_equal(ptr->recipient_context.recipient_id, ptr->recipient_context.recipient_id_len, rid, rid_len)) {
      return ptr;
    }
  }
  return NULL;
} 

#ifdef WITH_GROUPCOM
oscore_recipient_ctx_t *
oscore_find_recipient(const oscore_ctx_t *ctx,
                      const uint8_t *rid, uint8_t rid_len)
{
  if(ctx == NULL || rid == NULL || rid_len == 0) {
    return NULL;
  }
  for(oscore_recipient_ctx_t *r = ctx->recipient_chain;
      r != NULL; r = r->next_recipient) {
    if(bytes_equal(r->recipient_id, r->recipient_id_len, rid, rid_len)) {
      return r;
    }
  }
  return NULL;
}


oscore_recipient_ctx_t *
oscore_add_recipient(oscore_ctx_t *ctx,
                     uint8_t *rid, uint8_t rid_len)
{
  uint8_t info[INFO_BUFFER_LENGTH];
  uint8_t info_len;
  uint8_t next_index = 0;
  oscore_recipient_ctx_t *r;
  oscore_recipient_ctx_t *existing;

  if(ctx == NULL || ctx->mode != OSCORE_GROUP ||
     rid == NULL || rid_len == 0 ||
     rid_len > OSCORE_SENDER_ID_MAX_SUPPORTED_LEN ||
     ctx->id_context_len > OSCORE_MAX_ID_CONTEXT_LEN ||
     bytes_equal(ctx->sender_context.sender_id,
                 ctx->sender_context.sender_id_len,
                 rid, rid_len) ||
     oscore_find_recipient(ctx, rid, rid_len) != NULL) {
    return NULL;
  }

  /* Allocate a stable recipient index. */
  for(existing = ctx->recipient_chain;
      existing != NULL;
      existing = existing->next_recipient) {

    if(existing->recipient_index >= 32) {
      LOG_ERR("GROUP OSCORE: invalid recipient index\n");
      return NULL;
    }

    if(existing->recipient_index >= next_index) {
      next_index = existing->recipient_index + 1;
    }
  }

  /* The response bitmap supports 32 recipients. */
  if(next_index >= 32) {
    LOG_ERR("GROUP OSCORE: recipient index limit reached\n");
    return NULL;
  }

  info_len = compose_info(info, sizeof(info), ctx->alg,
                          rid, rid_len, ctx->id_context,
                          ctx->id_context_len,
                          "Key", CONTEXT_KEY_LEN);

  if(info_len == 0 || info_len > sizeof(info)) {
    return NULL;
  }

  r = memb_alloc(&recipient_memb);

  if(r == NULL) {
    return NULL;
  }

  memset(r, 0, sizeof(*r));

  r->recipient_id = rid;
  r->recipient_id_len = rid_len;
  r->curve = ctx->sender_context.curve;
  r->recipient_index = next_index;

  hkdf(ctx->master_salt,
       ctx->master_salt_len,
       ctx->master_secret,
       ctx->master_secret_len,
       info,
       info_len,
       r->recipient_key,
       CONTEXT_KEY_LEN);

  oscore_sliding_window_init(&r->sliding_window);

  r->next_recipient =
      ctx->recipient_context.next_recipient;

  ctx->recipient_context.next_recipient = r;

  LOG_INFO("GROUP OSCORE: recipient registered, index=%u\n",
           (unsigned)r->recipient_index);

  return r;
}

oscore_ctx_t *
oscore_find_group_context(const uint8_t *gid, uint8_t gid_len,
                          const uint8_t *rid, uint8_t rid_len)
{
  if(gid == NULL || gid_len == 0) {
    return NULL;
  }
  for(oscore_ctx_t *ctx = list_head(common_context_list);
      ctx != NULL; ctx = list_item_next(ctx)) {
    if(ctx->mode == OSCORE_GROUP && ctx->gid != NULL &&
       bytes_equal(ctx->gid, ctx->gid_len, gid, gid_len) &&
       oscore_find_recipient(ctx, rid, rid_len) != NULL) {
      return ctx;
    }
  }
  return NULL;
}
#endif /* WITH_GROUPCOM */

/* Token <=> SEQ association */
void
oscore_exchange_store_init(void)
{
  memb_init(&exchange_memb);
  list_init(exchange_list);
}

oscore_exchange_t*
oscore_get_exchange(const uint8_t *token, uint8_t token_len)
{
  for(oscore_exchange_t *ptr = list_head(exchange_list); ptr != NULL; ptr = list_item_next(ptr)) {
    if(bytes_equal(ptr->token, ptr->token_len, token, token_len)) {
      return ptr;
    }
  }
  return NULL;
}

bool
oscore_set_exchange(const uint8_t *token, uint8_t token_len, uint64_t seq, oscore_ctx_t *context)
{
  if (token_len > COAP_TOKEN_LEN)
  {
    LOG_ERR("Token too long %" PRIu8 " > %" PRIu8 "\n", token_len, COAP_TOKEN_LEN);
    return false;
  }

  oscore_exchange_t *existing = oscore_get_exchange(token, token_len);
  if(existing != NULL) {
    LOG_WARN("OSCORE duplicate token detected\n");
    return false;
  }

  oscore_exchange_t *new_exchange = memb_alloc(&exchange_memb);
  if (new_exchange == NULL) {
    #ifdef WITH_GROUPCOM
    if(context != NULL && context->mode == OSCORE_GROUP) {
      LOG_ERR("GROUP OSCORE: exchange store full\n");
      return false;
    }
    #endif
    /* If we are at capacity for Endpoint <-> Context associations: */
    LOG_WARN("oscore_set_exchange: out of memory, will try to make room\n");

    /* Remove first element in list, to make space for a new one. */
    /* The head of the list contains the oldest inserted item,
     * so most likely to never be coming back to us */
    new_exchange = list_pop(exchange_list);

    if (new_exchange == NULL) {
      LOG_ERR("oscore_set_exchange: failed to make room\n");
      return false;
    }
  }

  LOG_WARN("OSCORE_EXCHANGE_STORE,seq=%" PRIu64 ",token_len=%u\n",
         seq, (unsigned)token_len);

  memcpy(new_exchange->token, token, token_len);
  new_exchange->token_len = token_len;
  new_exchange->seq = seq;
  new_exchange->context = context;

  #ifdef WITH_GROUPCOM
    new_exchange->received_responses = 0;
    new_exchange->response_count = 0;
  #endif

  /* Add to end of the exchange list */
  list_add(exchange_list, new_exchange);

  return true;
}

void
oscore_remove_exchange(const uint8_t *token, uint8_t token_len)
{
  oscore_exchange_t *ptr = oscore_get_exchange(token, token_len);

  if(ptr != NULL) {

#ifdef WITH_GROUPCOM
    if(ptr->context != NULL &&
       ptr->context->mode == OSCORE_GROUP) {

      LOG_INFO(
          "GROUP_OSCORE_EXCHANGE_REMOVED,"
          "seq=%" PRIu64 ",responses=%u,bitmap=0x%08lx\n",
          ptr->seq,
          (unsigned)ptr->response_count,
          (unsigned long)ptr->received_responses);
    }
#endif /* WITH_GROUPCOM */

    list_remove(exchange_list, ptr);
    memb_free(&exchange_memb, ptr);
  }
}

#ifdef WITH_GROUPCOM
void
oscore_add_group_keys(oscore_ctx_t *ctx,  
   const uint8_t *snd_public_key,
   const uint8_t *snd_private_key,
   const uint8_t *rcv_public_key,
   COSE_ECDSA_Algorithms_t counter_signature_algorithm,
   COSE_Elliptic_Curves_t counter_signature_parameters)
{
    ctx->mode = OSCORE_GROUP;

    ctx->counter_signature_algorithm = counter_signature_algorithm;
    ctx->counter_signature_parameters = counter_signature_parameters;

    /* Currently only support these parameters */
    assert(counter_signature_algorithm == COSE_Algorithm_ES256);
    assert(counter_signature_parameters == COSE_Elliptic_Curve_P256);

    ctx->sender_context.public_key = snd_public_key;
    ctx->sender_context.private_key = snd_private_key;
    ctx->sender_context.curve = counter_signature_parameters;

    ctx->recipient_context.public_key = rcv_public_key;
    ctx->recipient_context.curve = counter_signature_parameters;
}
#endif /* WITH_GROUPCOM */
