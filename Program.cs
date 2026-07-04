using System;
using System.Windows.Forms;

namespace Main
{
    static class Program
    {
        [STAThread]
        static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Endurance.Start();
        }
    }
}