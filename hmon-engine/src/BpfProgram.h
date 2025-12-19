#pragma once
#include <memory>
#include <string>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>

template<typename SkeletonType>
class BpfProgram {
  public:
    using EventCallback = int(*)(void*, void*, size_t);
    using OpenLoadFunc = SkeletonType*(*)();
    using AttachFunc = int(*)(SkeletonType*);
    using DestroyFunc = void(*)(SkeletonType*);

    BpfProgram(const std::string& name, OpenLoadFunc openLoadFn, AttachFunc attachFn, DestroyFunc destroyFn)
      : name(name)
        , openLoadFn(openLoadFn)
        , attachFn(attachFn)
        , loaded(false)
        , attached(false)
        , skeleton(nullptr, destroyFn)
        , ringBuffer(nullptr, ring_buffer__free)
  {}

    ~BpfProgram() { 
      Cleanup(); 
    }

    BpfProgram(const BpfProgram&) = delete;
    BpfProgram& operator=(const BpfProgram&) = delete;

    BpfProgram(BpfProgram&& other) noexcept
      : name(std::move(other.name))
      , openLoadFn(other.openLoadFn)
      , attachFn(other.attachFn)
      , loaded(other.loaded)
      , attached(other.attached)
      , skeleton(std::move(other.skeleton))
      , ringBuffer(std::move(other.ringBuffer)) {
        other.loaded = false;
        other.attached = false;
      }

    BpfProgram& operator=(BpfProgram&& other) noexcept {
      if (this != &other) {
        Cleanup();

        name = std::move(other.name);
        openLoadFn = other.openLoadFn;
        attachFn = other.attachFn;
        loaded = other.loaded;
        attached = other.attached;
        skeleton = std::move(other.skeleton);
        ringBuffer = std::move(other.ringBuffer);

        other.loaded = false;
        other.attached = false;
      }
      return *this;
    }

    bool Load() {
      skeleton.reset(openLoadFn());
      if (!skeleton) {
        return false;
      }

      loaded = true;
      return true;
    }

    bool Attach() {
      if (!loaded || !skeleton) {
        return false;
      }

      int err = attachFn(skeleton.get());
      if (err) {
        return false;
      }

      attached = true;
      return true;
    }

    void Cleanup() {
      ringBuffer.reset();
      skeleton.reset();
      loaded = false;
      attached = false;
    }

    int GetMapFd(const std::string& mapName);

    bool UpdateMap(const std::string& mapName, const void* key, const void* value) {
      int mapFd = GetMapFd(mapName);
      if (mapFd < 0) {
        return false;
      }

      return bpf_map_update_elem(mapFd, key, value, BPF_ANY) == 0;
    }

    bool SetupRingBuffer(const std::string& mapName, EventCallback callback, void* context = nullptr) {
      int mapFd = GetMapFd(mapName);
      if (mapFd < 0) {
        return false;
      }

      ringBuffer.reset(ring_buffer__new(mapFd, callback, context, nullptr));
      return ringBuffer != nullptr;
    }

    int PollEvents(int timeoutMs) {
      if (!ringBuffer) {
        return -1;
      }

      return ring_buffer__poll(ringBuffer.get(), timeoutMs);
    }

    bool IsLoaded() const { return loaded; }
    bool IsAttached() const { return attached; }
    const std::string& Name() const { return name; }

  protected:
    SkeletonType* GetSkeleton() { return skeleton.get(); }
    const SkeletonType* GetSkeleton() const { return skeleton.get(); }

  private:
    std::string name;
    OpenLoadFunc openLoadFn;
    AttachFunc attachFn;

    bool loaded;
    bool attached;

    std::unique_ptr<SkeletonType, void(*)(SkeletonType*)> skeleton;
    std::unique_ptr<ring_buffer, void(*)(ring_buffer*)> ringBuffer;
};

