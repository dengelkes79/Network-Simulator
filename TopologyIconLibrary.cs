// Generated, unbranded device icons with optional per-user overrides.
using System;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Microsoft.Win32;

namespace CertExamStudio_V2._0
{
    internal static class TopologyIconLibrary
    {
        private static string IconDirectory => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "CertExamStudio", "TopologyIcons");
        private static readonly Dictionary<string, BitmapImage> Artwork = new(StringComparer.Ordinal);

        internal static FrameworkElement Make(string kind, double size)
        {
            var source = Load(kind);
            var image = new Image
            {
                Width = size, Height = size,
                Stretch = Stretch.Uniform,
                SnapsToDevicePixels = true,
                IsHitTestVisible = false,
                Source = source
            };
            RenderOptions.SetBitmapScalingMode(image, BitmapScalingMode.HighQuality);
            return image;
        }
        private static ImageSource Load(string kind)
        {
            var custom = Path.Combine(IconDirectory, kind + ".png");
            try
            {
                if (File.Exists(custom)) return Decode(File.ReadAllBytes(custom));
            }
            catch (Exception) { /* Corrupt or inaccessible override. Use the default artwork. */ }

            string icon = kind switch
            {
                "Router" or "Cisco2811" or "Cisco2911" or "SDWANAppliance" => "router",
                "Switch" or "Layer3Switch" or "NexusSwitch" or "Catalyst2960" or "Catalyst3650"
                    or "EthernetHub" or "NetworkTap" or "LoadBalancer" => "switch",
                "Firewall" or "IDSSensor" or "IPSSensor" or "VPNGateway" or "WAFProxy"
                    or "NetworkAccessControl" or "BastionHost" or "CertificateAuthority" or "SecretsVault" => "firewall",
                "Workstation" or "Laptop" or "ThinClient" or "Printer" or "MobileDevice"
                    or "IPPhone" or "IoTDevice" or "Monitoring" => "workstation",
                "Cloud" or "InternetWAN" => "cloud",
                "Database" or "Backup" or "NASStorage" or "SANStorageArray" => "database",
                "WirelessAP" or "WirelessLANController" => "wireless",
                _ => "server"
            };

            if (Artwork.TryGetValue(icon, out var image)) return image;
            var uri = new Uri($"pack://application:,,,/Assets/Icons/Topology/{icon}.png", UriKind.Absolute);
            image = new BitmapImage(uri);
            image.Freeze();
            Artwork.Add(icon, image);
            return image;
        }

        private static BitmapImage Decode(byte[] bytes)
        {
            var bitmap = new BitmapImage();
            using (var stream = new MemoryStream(bytes))
            {
                bitmap.BeginInit();
                bitmap.CacheOption = BitmapCacheOption.OnLoad;
                bitmap.StreamSource = stream;
                bitmap.EndInit();
            }
            bitmap.Freeze();
            return bitmap;
        }
        internal static bool ChooseOverride(Window owner, string kind)
        {
            var picker = new OpenFileDialog
            {
                Title = "Select " + kind + " topology icon",
                Filter = "Image files (*.png;*.jpg;*.jpeg)|*.png;*.jpg;*.jpeg|All files (*.*)|*.*",
                CheckFileExists = true
            };
            if (picker.ShowDialog(owner) != true) return false;
            try
            {
                // Decode and re-encode as PNG, so JPEG and PNG share one safe override format.
                var decoded = new BitmapImage();
                decoded.BeginInit();
                decoded.CacheOption = BitmapCacheOption.OnLoad;
                decoded.UriSource = new Uri(picker.FileName, UriKind.Absolute);
                decoded.EndInit();
                var encoder = new PngBitmapEncoder();
                encoder.Frames.Add(BitmapFrame.Create(decoded));
                Directory.CreateDirectory(IconDirectory);
                using (var output = File.Create(Path.Combine(IconDirectory, kind + ".png")))
                    encoder.Save(output);
                return true;
            }
            catch (Exception ex)
            {
                MessageBox.Show(owner, "Unable to load the selected icon: " + ex.Message,
                    "Icon selection", MessageBoxButton.OK, MessageBoxImage.Warning);
                return false;
            }
        }
        internal static bool ResetOverride(string kind)
        {
            var path = Path.Combine(IconDirectory, kind + ".png");
            if (!File.Exists(path)) return false;
            File.Delete(path);
            return true;
        }
    }
}
