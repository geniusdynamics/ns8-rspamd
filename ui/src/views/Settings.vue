<template>
  <cv-grid fullWidth>
    <cv-row>
      <cv-column class="page-title">
        <h2>{{ $t("settings.title") }}</h2>
      </cv-column>
    </cv-row>
    <cv-row v-if="failed">
      <cv-column>
        <NsInlineNotification kind="error" :title="$t('scanner.failed')" />
      </cv-column>
    </cv-row>
    <cv-row v-if="config">
      <cv-column>
        <NsTile>
          <h3>{{ $t("scanner.endpoint") }}</h3>
          <p>{{ config.endpoint || $t("scanner.unconfigured") }}</p>
          <p v-if="config.not_after">
            {{ $t("scanner.certificate", { date: config.not_after }) }}
          </p>
          <p v-if="!config.certificate_valid">
            {{ $t("scanner.certificate_unavailable") }}
          </p>
          <p>{{ $t("scanner.stage_hint") }}</p>
          <cv-form @submit.prevent="save">
            <NsTextInput
              v-model.trim="tlsName"
              :label="$t('scanner.tls_name')"
              :disabled="busy"
            />
            <NsTextInput
              v-model.trim="limit"
              :label="$t('scanner.limit')"
              :disabled="busy"
            />
            <NsToggle
              v-model="required"
              value="required"
              :label="$t('scanner.require_av')"
              :disabled="busy"
            />
            <NsTextInput
              v-model.trim="uuids"
              :label="$t('scanner.order')"
              :disabled="busy"
            />
            <ul v-if="config.providers.length">
              <li v-for="provider in config.providers" :key="provider.uuid">
                {{ provider.module_id }} · {{ provider.uuid }} ·
                {{
                  $t(
                    provider.credential_set
                      ? "scanner.linked"
                      : "scanner.unlinked"
                  )
                }}
              </li>
            </ul>
            <p v-if="config.last_provider">
              {{ $t("scanner.last_provider", { uuid: config.last_provider }) }}
            </p>
            <NsToggle
              v-if="config.tls_staged"
              v-model="activateTls"
              value="activateTls"
              :label="$t('scanner.activate_tls')"
              :disabled="busy"
            />
            <NsButton :disabled="busy" :loading="busy">
              {{ $t("settings.save") }}
            </NsButton>
          </cv-form>
        </NsTile>
        <NsTile class="consumer-settings">
          <h3>{{ $t("scanner.consumers") }}</h3>
          <p>{{ $t("scanner.verifier_hint") }}</p>
          <cv-form @submit.prevent="authorize">
            <NsTextInput
              v-model.trim="consumer"
              :label="$t('scanner.module_id')"
              :disabled="busy"
            />
            <NsTextInput
              v-model.trim="consumerUuid"
              :label="$t('scanner.module_uuid')"
              :disabled="busy"
            />
            <NsPasswordInput
              v-model.trim="verifier"
              :label="$t('scanner.verifier')"
              :disabled="busy"
            />
            <NsButton
              :disabled="busy || !consumer || !consumerUuid || !verifier"
            >
              {{ $t("scanner.authorize") }}
            </NsButton>
          </cv-form>
          <ul class="consumer-settings">
            <li v-for="grant in config.consumers" :key="grant.uuid">
              <p>
                {{ grant.module_id }} · {{ grant.uuid }} · {{ grant.changed }}
              </p>
              <NsButton kind="tertiary" :disabled="busy" @click="edit(grant)">
                {{ $t("scanner.rotate") }}
              </NsButton>
              <NsButton
                kind="danger--tertiary"
                :disabled="busy"
                @click="pending = grant"
              >
                {{ $t("scanner.revoke") }}
              </NsButton>
            </li>
          </ul>
          <div v-if="pending" role="alert">
            <p>
              {{ $t("scanner.confirm_revoke", { module: pending.module_id }) }}
            </p>
            <NsButton kind="danger" :disabled="busy" @click="revoke">
              {{ $t("scanner.revoke") }}
            </NsButton>
            <NsButton kind="secondary" :disabled="busy" @click="pending = null">
              {{ $t("scanner.cancel") }}
            </NsButton>
          </div>
        </NsTile>
      </cv-column>
    </cv-row>
  </cv-grid>
</template>

<script>
import scannerTasks from "../mixins/scannerTasks";

export default {
  name: "Settings",
  mixins: [scannerTasks],
  data() {
    return {
      tlsName: "",
      limit: "",
      required: false,
      uuids: "",
      activateTls: false,
      consumer: "",
      consumerUuid: "",
      verifier: "",
      pending: null,
    };
  },
  async created() {
    await this.refreshScanner();
    if (!this.config) return;
    this.tlsName = this.config.tls_name;
    this.limit = String(this.config.max_bytes);
    this.required = this.config.av_mode === "required";
    this.uuids = this.config.av_uuids.join(", ");
  },
  methods: {
    async save() {
      await this.scannerTask("configure-module", {
        tls_name: this.tlsName,
        max_bytes: Number(this.limit),
        av_mode: this.required ? "required" : "off",
        av_uuids: this.uuids
          .split(",")
          .map((uuid) => uuid.trim())
          .filter(Boolean),
        activate_tls: this.activateTls,
      });
      if (!this.failed) {
        this.activateTls = false;
        await this.refreshScanner();
      }
    },
    edit(grant) {
      this.consumer = grant.module_id;
      this.consumerUuid = grant.uuid;
      this.verifier = "";
    },
    async authorize() {
      const verifier = this.verifier;
      this.verifier = "";
      await this.scannerTask("authorize-scan-consumer", {
        consumer_module_id: this.consumer,
        consumer_module_uuid: this.consumerUuid,
        verifier_key: verifier,
      });
      if (!this.failed) await this.refreshScanner();
    },
    async revoke() {
      await this.scannerTask("revoke-scan-consumer", {
        consumer_module_uuid: this.pending.uuid,
      });
      if (!this.failed) {
        this.pending = null;
        await this.refreshScanner();
      }
    },
  },
};
</script>

<style scoped>
.consumer-settings {
  margin-top: 1.5rem;
}
p {
  margin: 0.5rem 0;
}
</style>
