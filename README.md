# NetactView-Appimage

Netactview is a graphical network connections viewer similar in functionality with netstat. It includes features like process information, host name retrieval, automatic refresh, sorting, filtering and csv save.

https://netactview.sourceforge.net/download.html#download

http://sourceforge.net/projects/netactview/files/netactview/netactview-0.6.4/netactview-0.6.4.tar.bz2/download

https://netactview.sourceforge.net/

https://sourceforge.net/p/netactview/code/

I want to create a uruntime-based appimage, further details available here: https://github.com/VHSgunzo/uruntime, cloned from source here: git clone https://github.com/VHSgunzo/uruntime.git && cd uruntime of NetactView so that it can run on any x86 systems with any linux os installed. I will be building this in github. using sharun https://github.com/VHSgunzo/sharun/releases/tag/v0.8.1. I need a full workflow .yml file; not a snippet. I don't need explanations. Once the appimage is built I would like a test environment to be created and the appimage to be tested within this workflow. I want the workflow to continue the build, test, amend (based on errors) loop until an appimage artifact has been produced.
