import argparse
import os
import sys
import win32service
import win32serviceutil
import win32event
import servicemanager

from target_agent import SarmatTargetAgent, DEFAULT_API_URL


class SarmatAgentService(win32serviceutil.ServiceFramework):
    _svc_name_ = 'SarmatTargetAgent'
    _svc_display_name_ = 'Sarmat Target Agent'
    _svc_description_ = 'Maintains Sarmat remote management and screen-session connectivity.'

    def __init__(self, args):
        win32serviceutil.ServiceFramework.__init__(self, args)
        self.stop_event = win32event.CreateEvent(None, 0, 0, None)
        self.running = True

    def SvcStop(self):
        self.running = False
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        win32event.SetEvent(self.stop_event)

    def SvcDoRun(self):
        servicemanager.LogMsg(
            servicemanager.EVENTLOG_INFORMATION_TYPE,
            servicemanager.PYS_SERVICE_STARTED,
            (self._svc_name_, ''),
        )
        tenant_id = os.getenv('SARMAT_TENANT_ID', '')
        api_url = os.getenv('SARMAT_API_URL', DEFAULT_API_URL)
        if not tenant_id:
            servicemanager.LogErrorMsg('SARMAT_TENANT_ID is not configured.')
            return

        agent = SarmatTargetAgent(api_url, tenant_id, '')
        agent.run()


def main():
    parser = argparse.ArgumentParser(description='Sarmat target agent')
    parser.add_argument('--install', action='store_true')
    parser.add_argument('--uninstall', action='store_true')
    parser.add_argument('--tenant-id', default='')
    parser.add_argument('--server', default='')
    parser.add_argument('--run', action='store_true')
    args = parser.parse_args()

    if args.install:
        if not args.tenant_id or not args.server:
            raise SystemExit('--tenant-id and --server are required with --install')
        os.environ['SARMAT_TENANT_ID'] = args.tenant_id
        os.environ['SARMAT_API_URL'] = args.server
        win32serviceutil.InstallService(
            pythonClassString='windows_service.SarmatAgentService',
            serviceName='SarmatTargetAgent',
            displayName='Sarmat Target Agent',
            startType=win32service.SERVICE_AUTO_START,
            exeName=sys.executable,
            exeArgs=f'--run --tenant-id={args.tenant_id} --server={args.server}',
            description='Maintains Sarmat remote management and screen-session connectivity.',
        )
        win32serviceutil.StartService('SarmatTargetAgent')
        print('Sarmat Target Agent service installed and started.')
        return

    if args.uninstall:
        win32serviceutil.RemoveService('SarmatTargetAgent')
        print('Sarmat Target Agent service removed.')
        return

    if args.run:
        os.environ['SARMAT_TENANT_ID'] = args.tenant_id or os.getenv('SARMAT_TENANT_ID', '')
        os.environ['SARMAT_API_URL'] = args.server or os.getenv('SARMAT_API_URL', DEFAULT_API_URL)
        if not os.environ['SARMAT_TENANT_ID']:
            raise SystemExit('--tenant-id is required with --run')
        win32serviceutil.HandleCommandLine(SarmatAgentService)
        return

    win32serviceutil.HandleCommandLine(SarmatAgentService)


if __name__ == '__main__':
    main()
