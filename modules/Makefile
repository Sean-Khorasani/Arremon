# Arremon first-party / fixture modules.
# Usage: make -C modules [TOP=../..] [BUILD=../build/modules]
TOP ?= ..
BUILD ?= $(TOP)/build/modules
CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -g0
MOD_CFLAGS = $(CFLAGS) -fPIC -fvisibility=hidden -Wno-deprecated-declarations -DMF_ACME_OPENSSL -I$(TOP)/include

# module-name:source-directory (no spaces)
MODULES := \
  test_headers:test_headers \
  test_async:test_async \
  test_kv:test_kv \
  test_stream:test_stream \
  test_tls_hello:test_tls_hello \
  test_request_body:test_request_body \
  waf:waf \
  llm_guard:llm_guard \
  pkcs11:pkcs11 \
  auth_basic:auth_basic \
  oidc:auth_oidc \
  otel:otel \
  acme:acme \
  extproc:extproc \
  codec_brotli:codec_brotli \
  codec_zstd:codec_zstd \
  wt_echo:wt_echo \
  auth_ldap:auth_ldap \
  regex:regex \
  geoip:geoip \
  log_http:log_http \
  lb_policy:lb_policy \
  cache_policy:cache_policy \
  cache_disk:cache_disk \
  session_redis:session_redis \
  scgi:scgi \
  uwsgi:uwsgi \
  ajp:ajp \
  modsecurity:modsecurity \
  coraza:coraza \
  secret_vault:secret_vault \
  ratelimit_shared:ratelimit_shared \
  wt_proxy:wt_proxy \
  wasm:wasm \
  test_crypto:test_crypto \
  test_http_client:test_http_client \
  test_obs:test_obs \
  test_session:test_session \
  test_secret:test_secret

# Per-module extra link flags (spaces allowed here).
LIBS_test_headers :=
LIBS_test_async :=
LIBS_test_kv :=
LIBS_test_stream :=
LIBS_test_tls_hello :=
LIBS_test_request_body :=
LIBS_waf :=
LIBS_llm_guard :=
LIBS_pkcs11 := -ldl
LIBS_auth_basic :=
LIBS_oidc := -lcrypto
LIBS_otel :=
LIBS_acme := -lssl -lcrypto
LIBS_extproc :=
LIBS_codec_brotli := -ldl
LIBS_codec_zstd := -ldl
LIBS_wt_echo :=
LIBS_auth_ldap := -ldl -lpthread
LIBS_regex := -lpcre2-8
LIBS_geoip :=
LIBS_log_http := -lpthread
LIBS_lb_policy :=
LIBS_cache_policy :=
LIBS_cache_disk := -lpthread
LIBS_session_redis := -lssl -lcrypto -lpthread
LIBS_scgi :=
LIBS_uwsgi :=
LIBS_ajp :=
LIBS_modsecurity := -ldl
LIBS_coraza := -ldl
LIBS_secret_vault :=
LIBS_ratelimit_shared :=
LIBS_wt_proxy :=
LIBS_wasm :=
LIBS_test_crypto := -lcrypto
LIBS_test_http_client := -lpthread
LIBS_test_obs :=
LIBS_test_session :=
LIBS_test_secret :=

MOD_NAMES := $(foreach m,$(MODULES),$(firstword $(subst :, ,$(m))))
all: $(patsubst %,$(BUILD)/libarremon_mod_%.so,$(MOD_NAMES))

define MOD_RULE
$(BUILD)/libarremon_mod_$(1).so: $(TOP)/modules/$(2)/*.c $(TOP)/modules/common/*.h $(TOP)/include/arremon/*.h
	@mkdir -p $(BUILD)
	$(CC) $(MOD_CFLAGS) -shared -Wl,-z,now -Wl,-z,relro -o $$@ $$(wildcard $(TOP)/modules/$(2)/*.c) $$(LIBS_$(1))
	@printf 'name=$(1)\nsha256=' > $$@.manifest; sha256sum $$@ | cut -d' ' -f1 >> $$@.manifest
	@if [ -n "$(MODULE_SIGNING_KEY)" ]; then \
		sh $(TOP)/scripts/sign_module_manifest.sh $$@ "$(if $(MODULE_SIGNING_KEY_ID),$(MODULE_SIGNING_KEY_ID),arremon-release-2026)" "$(MODULE_SIGNING_KEY)"; \
	fi
endef

$(foreach m,$(MODULES),$(eval $(call MOD_RULE,$(word 1,$(subst :, ,$(m))),$(word 2,$(subst :, ,$(m))))))

clean:
	rm -rf $(BUILD)
.PHONY: all clean
