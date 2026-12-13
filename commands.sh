sudo apt update && sudo apt install -y rsync open-vm-tools open-vm-tools-desktop

mkdir -p ~/iss_phase2 && cd ~/iss_phase2
cat /etc/os-release | head -4
uname -r
python3 --version
rsync --version | head -1
sha256sum --version | head -1
nproc; free -h; df -hT ~

python3 python_lab.py --sizes small --reps 1 --lab ~/backup_lab_trial

sudo python3 python_lab.py --drop-caches --lab /home/kali/backup_lab

sudo chown -R kali:kali /home/kali/backup_lab
cd ~/backup_lab/results/run_20261125_104745

cat environment.txt

grep -E "Backup & recovery|OS:|rsync  version|sha256sum \(|sizes=|Dataset|FULL|INCREMENTAL|snapshot check" run.log

grep -A1 "corruption" run.log | grep -v SUMMARY | tail -14

grep -E "(deletion|modification|addition|ransomware|total_loss) .*rep" run.log | tail -30

sed -n '/SUMMARY/,$p' run.log

cd ~/backup_lab/work/large/backup
ls -li snap_000_full/documents | head -4; ls -li snap_001_incr/documents | head -4
du -sh snap_000_full snap_001_incr

f=$(ls ~/backup_lab/work/large/live/documents/*.txt | head -1)
cp "$f" /tmp/a; cp /tmp/a /tmp/b
printf '\x01' | dd of=/tmp/b bs=1 seek=10 conv=notrunc 2>/dev/null
sha256sum /tmp/a /tmp/b

cd ~/backup_lab/work/large/live
sha256sum -c ~/backup_lab/results/run_20261125_104745/manifest_large.sha256 | tail -5
sha256sum -c ~/backup_lab/results/run_20261125_104745/manifest_large.sha256 | grep -c OK

cd ~/iss_phase2
python3 python_lab.py --sizes small --reps 1 --scenarios corruption deletion --lab ~/demo_lab

cd ~/backup_lab/results && tar czf ~/phase2_results.tar.gz run_*
