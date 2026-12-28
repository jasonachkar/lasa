package cli

import (
	"errors"
	"time"

	"github.com/jasonachkar/lasa/internal/fleet"
	"github.com/spf13/cobra"
)

func fleetScheduleCommand(path *string) *cobra.Command {
	var options fleet.Settings
	cmd := simpleFleetCmd("schedule", "Set fleet intervals and queue due assessments", path, func(c *cobra.Command, s *fleet.State) error {
		flags := c.Flags()
		for _, item := range []struct {
			flag  string
			value string
			dst   *string
		}{
			{"host-every", options.HostInterval, &s.Settings.HostInterval},
			{"device-every", options.DeviceInterval, &s.Settings.DeviceInterval},
			{"critical-every", options.CriticalReassess, &s.Settings.CriticalReassess},
			{"health-every", options.HealthInterval, &s.Settings.HealthInterval},
			{"stale-after", options.StaleAfter, &s.Settings.StaleAfter},
		} {
			if flags.Changed(item.flag) {
				if item.value == "" {
					return errors.New("provide a nonempty duration")
				}
				*item.dst = item.value
			}
		}
		if flags.Changed("host-workers") {
			if options.MaxHostConcurrency < 1 {
				return errors.New("choose at least one host worker")
			}
			s.Settings.MaxHostConcurrency = options.MaxHostConcurrency
		}
		if flags.Changed("device-workers") {
			if options.MaxDeviceConcurrency < 1 {
				return errors.New("choose at least one device worker")
			}
			s.Settings.MaxDeviceConcurrency = options.MaxDeviceConcurrency
		}
		if err := s.Settings.Validate(); err != nil {
			return err
		}
		s.ScheduleDue(time.Now().UTC())
		return nil
	})
	f := cmd.Flags()
	f.StringVar(&options.HostInterval, "host-every", "", "host assessment interval (15m to 720h)")
	f.StringVar(&options.DeviceInterval, "device-every", "", "device assessment interval (15m to 720h)")
	f.StringVar(&options.CriticalReassess, "critical-every", "", "critical reassessment interval (15m to 720h)")
	f.StringVar(&options.HealthInterval, "health-every", "", "integration health interval (1m to 24h)")
	f.StringVar(&options.StaleAfter, "stale-after", "", "evidence lifetime (1h to 720h)")
	f.IntVar(&options.MaxHostConcurrency, "host-workers", fleet.DefaultHostConcurrency, "concurrent host checks (1 to 32)")
	f.IntVar(&options.MaxDeviceConcurrency, "device-workers", fleet.DefaultDeviceConcurrency, "concurrent device checks (1 to 8)")
	return cmd
}
