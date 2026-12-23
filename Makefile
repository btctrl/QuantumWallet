CXX = g++
CXXFLAGS = -std=c++20 -O3 -Wall -pthread -I/usr/local/include
LDFLAGS = -L/usr/local/lib -loqs -lcrypto -lpthread
TARGET = QuantumWallet

all: $(TARGET)

$(TARGET): main.cpp httplib.h
$(CXX) $(CXXFLAGS) main.cpp -o $(TARGET) $(LDFLAGS)

clean:
rm -f $(TARGET)
