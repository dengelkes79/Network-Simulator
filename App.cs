using System;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Threading;

namespace CertExamStudio_V2._0
{
    internal static class AppDiagnostics
    {
        private static readonly object Gate=new();
        internal static string LogPath => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Network Simulator","Logs","application-errors.log");

        internal static void Record(string component,Exception error)
        {
            try
            {
                lock(Gate)
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(LogPath)!);
                    File.AppendAllText(LogPath,
                        "["+DateTimeOffset.Now.ToString("O")+"] "+component+
                        Environment.NewLine+error+Environment.NewLine+
                        new string('-',72)+Environment.NewLine,Encoding.UTF8);
                }
            }
            catch(Exception logFailure)
            {
                // Diagnostic logging must not recursively crash the application.
                System.Diagnostics.Trace.WriteLine("CertExam diagnostic logging failed: "+logFailure);
                System.Diagnostics.Trace.WriteLine(error);
            }
        }
    }

    public partial class App : Application
    {
        [STAThread]
        public static void Main(string[] args)
        {
            var application = new App { ShutdownMode = ShutdownMode.OnMainWindowClose };
            NetworkTopologyData? topology = null;
            string? path = args.FirstOrDefault();
            if (path != null)
            {
                try { topology = TopologyFile.Import(Path.GetFullPath(path)); }
                catch (Exception error) { MessageBox.Show(error.Message, "Could not open topology"); return; }
            }
            var designer = new NetworkTopologyEditor(topology);
            designer.InitializeStandalone(path);
            application.Run(designer);
        }

        public App()
        {
            DispatcherUnhandledException+=(sender,args)=>
            {
                AppDiagnostics.Record("WPF UI dispatcher (unhandled)",args.Exception);
                // The UI may be inconsistent. Log the defect and let the normal
                // unhandled-exception policy terminate; never silently continue.
                MessageBox.Show("Network Simulator encountered an unexpected error.\n"+
                    "Diagnostic log: "+AppDiagnostics.LogPath+"\n\n"+
                    args.Exception.Message,
                    "Network Simulator Error",MessageBoxButton.OK,MessageBoxImage.Error);
            };
            AppDomain.CurrentDomain.UnhandledException+=(sender,args)=>
            {
                if(args.ExceptionObject is Exception ex)
                    AppDiagnostics.Record("AppDomain (unhandled)",ex);
            };
            System.Threading.Tasks.TaskScheduler.UnobservedTaskException+=(sender,args)=>
            {
                AppDiagnostics.Record("Background task (unobserved)",args.Exception);
                // Do not mark the fault observed: retain framework policy.
            };
        }
    }
}

