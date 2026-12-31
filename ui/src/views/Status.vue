<template>
  <cv-grid fullWidth>
    <cv-row>
      <cv-column class="page-title">
        <h2>{{ $t("status.title") }}</h2>
      </cv-column>
    </cv-row>
    <cv-row>
      <cv-column>
        <NsInlineNotification
          v-if="failed"
          kind="error"
          :title="$t('scanner.failed')"
        />
        <NsTile v-if="config">
          <h3>
            {{ $t(config.ready ? "scanner.ready" : "scanner.not_ready") }}
          </h3>
          <p>{{ config.endpoint || $t("scanner.unconfigured") }}</p>
          <p>
            {{
              $t(
                config.worker_ready
                  ? "scanner.worker_ready"
                  : "scanner.worker_unavailable"
              )
            }}
          </p>
          <p>
            {{
              $t(
                config.bayes_ready
                  ? "scanner.bayes_ready"
                  : "scanner.bayes_unavailable"
              )
            }}
          </p>
          <p>
            {{
              $t(
                config.av_mode === "required"
                  ? "scanner.av_required"
                  : "scanner.av_off"
              )
            }}
          </p>
          <p v-if="config.av_status && config.av_mode === 'required'">
            {{ $t(`scanner.av_status.${config.av_status}`) }}
          </p>
          <p v-if="config.last_provider">
            {{ $t("scanner.last_provider", { uuid: config.last_provider }) }}
          </p>
        </NsTile>
        <NsButton kind="tertiary" :disabled="busy" @click="refreshScanner">
          {{ $t("scanner.refresh") }}
        </NsButton>
      </cv-column>
    </cv-row>
  </cv-grid>
</template>

<script>
import scannerTasks from "../mixins/scannerTasks";

export default {
  name: "Status",
  mixins: [scannerTasks],
  created() {
    this.refreshScanner();
  },
};
</script>
