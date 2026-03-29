using System;
using System.Collections.Generic;
using System.Text;
using SharpPcap;
using SharpPcap.LibPcap;

namespace IP_Geo_MapperCore
{
    public class CaptureInterface
    {
        //this class will use npcap to interface with the nic.

        //needs to list the available interfaces, a method to start the capture
        //forcing promiscous mode so it can see the cisco switch span traffic, and a method to stop the capture (would be good to also add a way to pause and restart, + fresh restart)


        //triggers an event everytime a packet is captured.

        public event Action<PacketCapture> Capture;
        public bool isTheCaptureStarted { get; private set; }

        private ILiveDevice? liveDeviceBeingUsed;

        public IReadOnlyList<ILiveDevice> GetInterfaces() => CaptureDeviceList.Instance;

        public void StartCapture(int deviceIndex, int readTimeoutMilliseconds = 1000)
        {
            if (isTheCaptureStarted) return;
            StopCapture();
            var devices = CaptureDeviceList.Instance;
            if (devices.Count < 1) throw new InvalidOperationException("No capture devices found. Is Npcap installed?");
            if (deviceIndex < 0 || deviceIndex >= devices.Count) throw new ArgumentOutOfRangeException(nameof(deviceIndex));
            liveDeviceBeingUsed = devices[deviceIndex];
            liveDeviceBeingUsed.OnPacketArrival += dev_OnPacketArrival;
            liveDeviceBeingUsed.Open(DeviceModes.Promiscuous, read_timeout: readTimeoutMilliseconds);
            liveDeviceBeingUsed.StartCapture();
            isTheCaptureStarted = true;
        }

        //private set here so methods cannot be called to change the on or off state of this boolean outside of the captureinterface class.


        public void CaptureListInterfacesandBeginCapture()
        {

            if (isTheCaptureStarted) return;
            StopCapture();
            ListInterfaces();

        }


        public void ListInterfaces()
        {
            var ver = Pcap.SharpPcapVersion;
            Console.WriteLine("SharpPcap Version: {0}", ver);


            var devices = CaptureDeviceList.Instance;

            if (devices.Count < 1)
            {
                Console.WriteLine("Network Interfaces were not found on this machine. More than likely you have not installed npcap as this driver is required!!");
                return;


            }


            Console.WriteLine();
            Console.WriteLine("Here are the following interfaces found on this machine:");
            Console.WriteLine();


            int i = 0;

            //using a foreach variable to hold for each device found in the devices capture list.

            foreach (var device in devices)
            {
                Console.WriteLine("{0}) {1} {2}", i, device.Name, device.Description);
                i++;
            }


            Console.WriteLine();
            Console.WriteLine("Please select the intended interface:");
            i = int.Parse(Console.ReadLine());

            

            StartCapture(i);

            




        }


        public void StopCapture()
        {
            if (!isTheCaptureStarted) return;

            if (liveDeviceBeingUsed != null)
            {
                liveDeviceBeingUsed.StopCapture();
                liveDeviceBeingUsed.Close();
                liveDeviceBeingUsed.OnPacketArrival -= dev_OnPacketArrival;
                liveDeviceBeingUsed = null;
            }

            isTheCaptureStarted= false;
        }








        private void dev_OnPacketArrival(object sender, PacketCapture e)
        {
            var packetAnalysis = e.GetPacket();
            Capture?.Invoke(e);
        }











    }
}
