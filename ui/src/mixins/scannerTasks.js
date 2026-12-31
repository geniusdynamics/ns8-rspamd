import { mapState } from "vuex";
import { TaskService, UtilService } from "@nethserver/ns8-ui-lib";

export default {
  mixins: [TaskService, UtilService],
  computed: mapState(["core", "instanceName", "appName"]),
  data() {
    return { busy: false, failed: false, config: null };
  },
  methods: {
    async scannerTask(action, data = {}) {
      this.busy = true;
      this.failed = false;
      const eventId = this.getUuid();
      const events = ["completed", "aborted", "validation-failed"].map(
        (state) => `${action}-${state}-${eventId}`
      );
      const root = this.core.$root;
      try {
        const output = await new Promise((resolve, reject) => {
          root.$once(events[0], (_, result) => resolve(result.output));
          root.$once(events[1], reject);
          root.$once(events[2], reject);
          this.createModuleTaskForApp(this.instanceName, {
            action,
            data,
            extra: { title: this.$t(`scanner.actions.${action}`), eventId },
          }).catch(reject);
        });
        return output;
      } catch {
        this.failed = true;
        return null;
      } finally {
        events.forEach((name) => root.$off(name));
        this.busy = false;
      }
    },
    async refreshScanner() {
      const output = await this.scannerTask("get-configuration");
      if (output) this.config = output;
    },
  },
};
