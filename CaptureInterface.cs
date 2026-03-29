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



        public static void ListInterfaces()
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



            using var dev = devices[i];


            //dev is the new variable that holds the chosen device from the index that was actually selected.
            dev.OnPacketArrival += new PacketArrivalEventHandler(dev_OnPacketArrival);


            int readTimeoutMilliseconds = 1000;



            dev.Open(DeviceModes.Promiscuous | DeviceModes.DataTransferUdp, read_timeout: readTimeoutMilliseconds);


            Console.WriteLine();

            




        }













    }
}
